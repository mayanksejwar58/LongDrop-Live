// Secure wrapper around the WebRTC DataChannel.
// Raw application messages are not exposed until HMAC and AES-GCM checks pass.
import { random, deriveKeys, createCipher } from './crypto.js';

export const JSON_MESSAGE = 0;
export const DATA_MESSAGE = 1;
const te = new TextEncoder();
const td = new TextDecoder();

export function secureChannel(dc, {
  secret, transferId, isSender, onReady, onMessage, onError, onClose, onIntegrity,
}) {
  const mySalt = random(16);
  let cipher = null;
  let incoming = Promise.resolve();
  dc.binaryType = 'arraybuffer';
  dc.bufferedAmountLowThreshold = 1024 * 1024;

  const api = {
    async sendData(bytes) {
      await api.drain();
      if (!api.isOpen()) throw new Error('Connection closed before data could be sent.');
      dc.send(await cipher.seal(DATA_MESSAGE, bytes));
    },
    async sendJson(object) {
      if (!api.isOpen()) throw new Error('Connection closed before control message could be sent.');
      dc.send(await cipher.seal(JSON_MESSAGE, te.encode(JSON.stringify(object))));
    },
    isOpen: () => dc.readyState === 'open',
    async drain(limit = 4 * 1024 * 1024) {
      if (!api.isOpen()) throw new Error('Connection closed before network buffer could drain.');
      if (dc.bufferedAmount < limit) return;
      await new Promise((resolve) => {
        const done = () => {
          dc.removeEventListener('bufferedamountlow', done);
          dc.removeEventListener('close', done);
          resolve();
        };
        dc.addEventListener('bufferedamountlow', done, { once: true });
        dc.addEventListener('close', done, { once: true });
        // Re-check after registering listeners to avoid missing a close/low event
        // that happens between the first bufferedAmount check and registration.
        if (!api.isOpen() || dc.bufferedAmount < limit) done();
      });
      if (!api.isOpen()) throw new Error('Connection closed while waiting for network buffer.');
    },
    close: () => dc.close(),
  };

  async function handle(data) {
    if (!cipher) {
      const theirs = new Uint8Array(data);
      if (theirs.byteLength !== 16) {
        throw new Error('Invalid key-agreement salt received.');
      }
      const salt = new Uint8Array(32);
      salt.set(isSender ? mySalt : theirs, 0);
      salt.set(isSender ? theirs : mySalt, 16);
      const keys = await deriveKeys(secret, salt);
      cipher = isSender
        ? createCipher(keys.toReceiverAes, keys.toSenderAes, keys.toReceiverHmac, keys.toSenderHmac, transferId)
        : createCipher(keys.toSenderAes, keys.toReceiverAes, keys.toSenderHmac, keys.toReceiverHmac, transferId);
      await onReady(api);
      return;
    }

    const opened = await cipher.open(data);
    onIntegrity?.({ hmac: opened.hmacVerified, aesGcm: opened.aesGcmVerified });
    const message = opened.type === JSON_MESSAGE
      ? JSON.parse(td.decode(opened.payload))
      : opened.payload;
    await onMessage(opened.type, message);
  }

  let failed = false;
  dc.onopen = () => dc.send(mySalt);
  dc.onclose = () => onClose?.();
  dc.onerror = () => {
    if (!failed) onError?.(new Error('WebRTC data channel reported a transport error.'));
  };
  dc.onmessage = (event) => {
    incoming = incoming.then(() => !failed && handle(event.data)).catch((error) => {
      failed = true;
      console.error('LongDrop secure channel rejected data:', error);
      onError?.(error);
    });
  };
  return api;
}

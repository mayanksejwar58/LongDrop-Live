import { createMeter } from './stats.js';
import { sha256 } from './crypto.js';
import { $, show, setStatus, setEncryption, setShaStatus, setHmacStatus, showFile, showProgress } from './ui.js';

export const CHUNK = 32 * 1024;
const WINDOW = 4 * 1024 * 1024;

function joinBytes(first, second) {
  const output = new Uint8Array(first.byteLength + second.byteLength);
  output.set(first, 0);
  output.set(second, first.byteLength);
  return output;
}

export function createSender(file, { onComplete, onRedeem }) {
  let channel;
  let meter;
  let confirmed = 0;
  let sent = 0;
  let wake = null;
  let sending = false;
  const totalChunks = Math.ceil(file.size / CHUNK);

  async function sendFile() {
    if (sending) return;
    sending = true;
    sent = 0;
    confirmed = 0;
    meter = createMeter(file.size);
    setStatus('Encrypting and sending file chunks');

    try {
      for (let offset = 0, index = 0; offset < file.size; offset += CHUNK, index += 1) {
        while (sent - confirmed >= WINDOW && channel.isOpen()) {
          await new Promise((resolve) => {
            wake = resolve;
            setTimeout(resolve, 200);
          });
        }
        await channel.drain();
        if (!channel.isOpen()) throw new Error('Receiver disconnected during transfer');

        // Read one 32 KiB slice only. A multi-gigabyte file is never loaded into RAM.
        const bytes = new Uint8Array(await file.slice(offset, offset + CHUNK).arrayBuffer());
        const digest = await sha256(bytes);
        const payload = joinBytes(digest, bytes); // SHA-256 digest + original file chunk
        await channel.sendData(payload);          // AES-GCM + HMAC are applied by channel.js
        sent += bytes.byteLength;
        if ((index + 1) % 128 === 0 || index + 1 === totalChunks) {
          setShaStatus(`SHA-256 generated for ${index + 1}/${totalChunks} chunks`);
        }
      }

      await channel.sendJson({ type: 'done', size: file.size, chunks: totalChunks });
      setStatus('All chunks sent. Waiting for receiver verification and completion');
    } finally {
      sending = false;
    }
  }

  return {
    async ready(secure) {
      channel = secure;
      confirmed = 0;
      setEncryption('AES-256-GCM active');
      setHmacStatus('HMAC-SHA-256 active for every frame');
      setShaStatus('SHA-256 ready; calculated for each file chunk');
    },

    async message(type, message) {
      if (type !== 0) throw new Error('Unexpected binary message received by sender');

      if (message.type === 'hello') {
        setEncryption('AES-256-GCM active');
        showFile(file.name, file.size);
        await channel.sendJson({
          type: 'meta',
          name: file.name,
          size: file.size,
          mime: file.type || 'application/octet-stream',
          chunkSize: CHUNK,
          totalChunks,
          checks: ['SHA-256 per chunk', 'HMAC-SHA-256 per encrypted frame', 'AES-256-GCM tag'],
        });
        setStatus('Waiting for the receiver to accept the one-time link');

      } else if (message.type === 'accept') {
        // This Accept has already passed HMAC-SHA-256 and AES-GCM verification
        // inside channel.js. Only now may the sender consume the one-time link.
        try {
          await onRedeem();
          await channel.sendJson({ type: 'accept-confirm' });
        } catch (error) {
          await channel.sendJson({ type: 'reject', reason: error.message }).catch(() => {});
          setStatus(`One-time invitation could not be redeemed: ${error.message}`);
          return;
        }

        setStatus('Receiver authenticated. One-time link redeemed. Ready to send');
        show('start');
        $('start').onclick = () => {
          show('start', false);
          sendFile().catch((error) => {
            console.error(error);
            setStatus(`Transfer stopped: ${error.message}`);
          });
        };

      } else if (message.type === 'ack') {
        if (!Number.isSafeInteger(message.received) || message.received < confirmed || message.received > sent) {
          throw new Error('Invalid or decreasing receiver acknowledgement. Transfer stopped.');
        }
        confirmed = message.received;
        showProgress(meter.update(confirmed), 'authenticated and written by receiver');
        wake?.();
        wake = null;

      } else if (message.type === 'complete') {
        if (message.received !== file.size || message.chunks !== totalChunks) {
          throw new Error('Receiver completion report does not match the original file');
        }
        showProgress(meter.update(file.size), 'authenticated and written by receiver');
        setStatus('Completed: receiver authenticated every chunk and saved the file');
        onComplete();

      } else if (message.type === 'integrity-error') {
        throw new Error('Receiver reported an integrity verification failure');
      }
    },
  };
}

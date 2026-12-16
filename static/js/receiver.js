import { DATA_MESSAGE } from './channel.js';
import { sha256, equalBytes } from './crypto.js';
import { createMeter } from './stats.js';
import { $, show, setStatus, setEncryption, setShaStatus, setHmacStatus, setTamper, showFile, showProgress } from './ui.js';

const ACK_BYTES = 256 * 1024;
const ACK_INTERVAL_MS = 500;
const MEMORY_LIMIT = 500 * 1024 * 1024;
const DIGEST_BYTES = 32;

export function createReceiver({ onComplete }) {
  let channel;
  let meta;
  let writer;
  let meter;
  let parts = [];
  let received = 0;
  let lastAck = 0;
  let lastAckAt = 0;
  let verifiedChunks = 0;
  let accepted = false;
  let peerAuthenticated = false;
  let lastProgressPaint = 0;

  async function accept() {
    try {
      if (window.showSaveFilePicker) {
        const handle = await window.showSaveFilePicker({ suggestedName: meta.name });
        writer = await handle.createWritable();
      } else if (meta.size > MEMORY_LIMIT) {
        setStatus('This browser cannot safely save a file this large. Use desktop Chrome or Edge.');
        return;
      }
    } catch (error) {
      if (error?.name === 'AbortError') {
        setStatus('Save location selection cancelled. The one-time link has not been used.');
      } else {
        setStatus('Choose a save location before accepting the transfer.');
      }
      return;
    }

    show('accept', false);
    setStatus('Waiting for sender to authenticate your acceptance…');
    await channel.sendJson({ type: 'accept' });
  }

  async function sendAck(force = false) {
    if (!channel?.isOpen() || received === lastAck) return;
    const now = performance.now();
    if (!force && received - lastAck < ACK_BYTES && now - lastAckAt < ACK_INTERVAL_MS) return;
    lastAck = received;
    lastAckAt = now;
    await channel.sendJson({ type: 'ack', received });
  }

  async function write(payload) {
    if (!accepted) throw new Error('File data arrived before receiver acceptance');
    if (payload.byteLength <= DIGEST_BYTES) throw new Error('Chunk is missing its SHA-256 digest');

    const expectedDigest = payload.subarray(0, DIGEST_BYTES);
    const bytes = payload.subarray(DIGEST_BYTES);
    const actualDigest = await sha256(bytes);
    if (!equalBytes(expectedDigest, actualDigest)) {
      setTamper('TAMPER DETECTED: SHA-256 chunk digest does not match. The file was not accepted.');
      throw new Error('SHA-256 verification failed: chunk content was modified or corrupted');
    }

    if (bytes.byteLength > 32 * 1024) throw new Error('Received chunk exceeds the negotiated chunk size');
    if (received + bytes.byteLength > meta.size) throw new Error('Unexpected data beyond declared file size');

    // Acknowledge only after authenticated bytes have been written to disk or
    // accepted into the browser's bounded-memory fallback.
    if (writer) await writer.write(bytes);
    else parts.push(bytes.slice());

    received += bytes.byteLength;
    verifiedChunks += 1;
    const now = performance.now();
    if (verifiedChunks === 1 || verifiedChunks % 128 === 0 || verifiedChunks === meta.totalChunks) {
      setShaStatus(`SHA-256 verified for ${verifiedChunks}/${meta.totalChunks} chunks`);
    }
    if (verifiedChunks === 1) setStatus('Receiving encrypted chunks. Authentication checks are passing.');
    if (now - lastProgressPaint >= 150 || received === meta.size) {
      showProgress(meter.update(received), writer ? 'authenticated and written to disk' : 'authenticated and buffered in memory');
      lastProgressPaint = now;
    }
    await sendAck(false);
  }

  async function finish(message) {
    if (!accepted || received !== meta.size || verifiedChunks !== meta.totalChunks) {
      throw new Error('File is incomplete: size or SHA-256 chunk count does not match');
    }
    if (message.size !== meta.size || message.chunks !== meta.totalChunks) {
      throw new Error('Final transfer manifest does not match the received file');
    }

    await sendAck(true);
    if (writer) {
      await writer.close();
      writer = null;
    } else {
      const url = URL.createObjectURL(new Blob(parts, { type: meta.mime }));
      const link = document.createElement('a');
      link.href = url;
      link.download = meta.name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      parts = [];
    }

    showProgress(meter.update(received), 'authenticated and saved');
    setStatus('Completed: SHA-256, HMAC-SHA-256 and AES-GCM checks passed.');
    await channel.sendJson({ type: 'complete', received, chunks: verifiedChunks });
    onComplete();
  }

  return {
    async ready(secure) {
      channel = secure;
      setEncryption('AES-256-GCM key established; waiting for authenticated peer message');
      setShaStatus('Waiting for first file chunk');
      setHmacStatus('HMAC-SHA-256 frame verification enabled');
      await channel.sendJson({ type: 'hello' });
    },
    async message(type, message) {
      if (type === DATA_MESSAGE) return write(message);
      if (message.type === 'done') return finish(message);
      if (message.type === 'accept-confirm') {
        accepted = true;
        meter = createMeter(meta.size);
        lastAckAt = performance.now();
        show('progress');
        showProgress(meter.update(0), 'waiting for first authenticated chunk');
        setStatus('One-time link redeemed. Receiver authenticated and ready to receive.');
        return;
      }
      if (message.type === 'reject') {
        await writer?.abort().catch(() => {});
        writer = null;
        setTamper(`TRANSFER NOT ACCEPTED: ${String(message.reason || 'Sender could not redeem this invitation')}`);
        setStatus('The sender did not accept this transfer. Request a new link if needed.');
        return;
      }
      if (message.type === 'meta') {
        const safeName = String(message.name).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, 200) || 'file';
        const size = Number(message.size);
        const totalChunks = Number(message.totalChunks);
        if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(totalChunks) || totalChunks < 0) {
          throw new Error('Sender provided invalid file metadata');
        }
        if (message.chunkSize !== 32 * 1024 || Math.ceil(size / message.chunkSize) !== totalChunks) {
          throw new Error('File chunk manifest is invalid');
        }
        meta = {
          name: safeName,
          size,
          totalChunks,
          chunkSize: message.chunkSize,
          mime: String(message.mime || 'application/octet-stream').slice(0, 120),
        };
        peerAuthenticated = true;
        setEncryption('AES-256-GCM active; peer authenticated by successful decryption');
        setHmacStatus('HMAC-SHA-256 verified for incoming control frame');
        showFile(meta.name, meta.size);
        show('accept');
        $('accept').onclick = accept;
        setStatus('Review the file and accept only if you expected it. The one-time link is consumed on acceptance.');
      }
    },
    async peerClosedBeforeAuthentication() {
      if (!peerAuthenticated) {
        setTamper('PEER AUTHENTICATION NOT COMPLETED: wrong link key or connection interrupted before verification. No file was written.');
      }
    },
    async abort() {
      parts = [];
      await writer?.abort().catch(() => {});
      writer = null;
    },
  };
}

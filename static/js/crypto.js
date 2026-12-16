// LongDrop cryptography layer.
// AES-256-GCM protects confidentiality and authenticates each frame.
// HMAC-SHA-256 is derived as a separate key and authenticates the complete
// encrypted frame. SHA-256 checks each decrypted file chunk independently.
const te = new TextEncoder();

export class LongDropIntegrityError extends Error {
  constructor(message) {
    super(message);
    this.name = 'LongDropIntegrityError';
  }
}

export const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export const toB64 = (bytes) =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

export const fromB64 = (text) => {
  const normalized = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
};

function concatBytes(...parts) {
  const length = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

// HKDF-SHA-256 derives different keys for each direction and purpose.
// Never reuse the AES key as an HMAC key.
export async function deriveKeys(secret, salt) {
  if (!(secret instanceof Uint8Array) || secret.byteLength !== 32) {
    throw new LongDropIntegrityError('The transfer secret must be exactly 32 bytes.');
  }
  if (!(salt instanceof Uint8Array) || salt.byteLength !== 32) {
    throw new LongDropIntegrityError('The key-derivation salt must be exactly 32 bytes.');
  }

  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  const deriveAes = (info) => crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  const deriveHmac = (info) => crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) },
    base,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify'],
  );

  const [toReceiverAes, toSenderAes, toReceiverHmac, toSenderHmac] = await Promise.all([
    deriveAes('LongDrop/v1/to-receiver/AES-256-GCM'),
    deriveAes('LongDrop/v1/to-sender/AES-256-GCM'),
    deriveHmac('LongDrop/v1/to-receiver/HMAC-SHA-256'),
    deriveHmac('LongDrop/v1/to-sender/HMAC-SHA-256'),
  ]);

  return { toReceiverAes, toSenderAes, toReceiverHmac, toSenderHmac };
}

export async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

export function equalBytes(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let difference = 0;
  for (let i = 0; i < a.byteLength; i += 1) difference |= a[i] ^ b[i];
  return difference === 0;
}

// Frame: sequence(4) | nonce(12) | AES-GCM ciphertext+tag | HMAC-SHA-256(32)
// AES-GCM AAD: transfer ID + sequence header.
// HMAC input: transfer ID + sequence + nonce + ciphertext + AES-GCM tag.
export function createCipher(sendAesKey, receiveAesKey, sendHmacKey, receiveHmacKey, transferId) {
  const idBytes = te.encode(transferId);
  let sendSeq = 0;
  let receiveSeq = 0;
  let receiveNoncePrefix = null;
  // Unique random prefix per directional key/session plus a monotonic counter
  // guarantees a distinct 96-bit GCM nonce for every frame under this key.
  const sendNoncePrefix = random(8);

  const aad = (header) => concatBytes(idBytes, header);
  const macInput = (header, nonce, ciphertext) => concatBytes(idBytes, header, nonce, ciphertext);

  return {
    async seal(type, payload) {
      if (sendSeq > 0xffffffff) throw new Error('Transfer frame counter exhausted.');
      const sequence = sendSeq;
      sendSeq += 1; // consume the nonce counter even if a later crypto operation fails
      const header = new Uint8Array(4);
      new DataView(header.buffer).setUint32(0, sequence, false);
      const nonce = new Uint8Array(12);
      nonce.set(sendNoncePrefix, 0);
      new DataView(nonce.buffer).setUint32(8, sequence, false);
      const plain = new Uint8Array(1 + payload.byteLength);
      plain[0] = type;
      plain.set(payload, 1);

      const encrypted = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad(header), tagLength: 128 },
        sendAesKey,
        plain,
      ));
      const macBytes = macInput(header, nonce, encrypted);
      const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', sendHmacKey, macBytes));
      return concatBytes(header, nonce, encrypted, hmac);
    },

    async open(data) {
      const frame = data instanceof Uint8Array ? data : new Uint8Array(data);
      const minimumLength = 4 + 12 + 16 + 32 + 1;
      if (frame.byteLength < minimumLength) {
        throw new LongDropIntegrityError('Invalid encrypted frame length. The data may be truncated or modified.');
      }

      const header = frame.subarray(0, 4);
      const nonce = frame.subarray(4, 16);
      const encrypted = frame.subarray(16, frame.byteLength - 32);
      const receivedHmac = frame.subarray(frame.byteLength - 32);

      const validHmac = await crypto.subtle.verify(
        'HMAC', receiveHmacKey, receivedHmac, macInput(header, nonce, encrypted),
      );
      if (!validHmac) {
        throw new LongDropIntegrityError(
          'HMAC-SHA-256 verification failed. The link key may be wrong or the frame may have been tampered with.',
        );
      }

      const seq = new DataView(header.buffer, header.byteOffset, 4).getUint32(0, false);
      if (seq !== receiveSeq) {
        throw new LongDropIntegrityError(
          `Replay/order check failed: expected frame ${receiveSeq}, received ${seq}. Transfer stopped.`,
        );
      }
      const nonceSequence = new DataView(nonce.buffer, nonce.byteOffset + 8, 4).getUint32(0, false);
      if (nonceSequence !== seq) {
        throw new LongDropIntegrityError('Nonce/sequence mismatch detected. Transfer stopped.');
      }
      const noncePrefix = nonce.subarray(0, 8);
      if (receiveNoncePrefix && !equalBytes(receiveNoncePrefix, noncePrefix)) {
        throw new LongDropIntegrityError('Nonce prefix changed within one encryption session. Transfer stopped.');
      }

      let plain;
      try {
        plain = new Uint8Array(await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: aad(header), tagLength: 128 },
          receiveAesKey,
          encrypted,
        ));
      } catch {
        throw new LongDropIntegrityError(
          'AES-256-GCM authentication failed. The secret key is incorrect or encrypted data was modified.',
        );
      }
      if (!receiveNoncePrefix) receiveNoncePrefix = noncePrefix.slice();
      receiveSeq += 1;
      return { type: plain[0], payload: plain.subarray(1), hmacVerified: true, aesGcmVerified: true };
    },
  };
}

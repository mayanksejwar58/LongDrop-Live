import test from 'node:test';
import assert from 'node:assert/strict';
const { random, deriveKeys, createCipher, sha256 } = await import('../static/js/crypto.js');

function pair(keys, transferId = 'test-transfer') {
  return {
    sender: createCipher(keys.toReceiverAes, keys.toSenderAes, keys.toReceiverHmac, keys.toSenderHmac, transferId),
    receiver: createCipher(keys.toSenderAes, keys.toReceiverAes, keys.toSenderHmac, keys.toReceiverHmac, transferId),
  };
}

test('AES-GCM + HMAC frame round trip succeeds', async () => {
  const keys = await deriveKeys(random(32), random(32));
  const c = pair(keys);
  const original = new TextEncoder().encode('LongDrop test payload');
  const frame = await c.sender.seal(1, original);
  const result = await c.receiver.open(frame);
  assert.equal(new TextDecoder().decode(result.payload), 'LongDrop test payload');
  assert.equal(result.hmacVerified, true);
  assert.equal(result.aesGcmVerified, true);
});

test('SHA-256 digest is 32 bytes', async () => {
  const digest = await sha256(new TextEncoder().encode('abc'));
  assert.equal(digest.byteLength, 32);
});

test('modified encrypted frame is rejected by HMAC', async () => {
  const keys = await deriveKeys(random(32), random(32));
  const c = pair(keys);
  const frame = await c.sender.seal(1, new Uint8Array([1, 2, 3]));
  frame[20] ^= 1;
  await assert.rejects(() => c.receiver.open(frame), /HMAC-SHA-256 verification failed/);
});

test('changed secret key is rejected by HMAC', async () => {
  const salt = random(32);
  const senderKeys = await deriveKeys(random(32), salt);
  const receiverKeys = await deriveKeys(random(32), salt);
  const sender = pair(senderKeys).sender;
  const receiver = pair(receiverKeys).receiver;
  const frame = await sender.seal(0, new TextEncoder().encode('hello'));
  await assert.rejects(() => receiver.open(frame), /HMAC-SHA-256 verification failed/);
});

test('replayed frame is rejected by sequence check', async () => {
  const keys = await deriveKeys(random(32), random(32));
  const c = pair(keys);
  const frame = await c.sender.seal(1, new Uint8Array([9]));
  await c.receiver.open(frame);
  await assert.rejects(() => c.receiver.open(frame), /Replay\/order check failed/);
});

test('sequential frames use distinct AES-GCM nonces', async () => {
  const keys = await deriveKeys(random(32), random(32));
  const sender = pair(keys).sender;
  const first = await sender.seal(1, new Uint8Array([1]));
  const second = await sender.seal(1, new Uint8Array([2]));
  assert.notDeepEqual(first.slice(4, 16), second.slice(4, 16));
  assert.equal(new DataView(first.buffer, first.byteOffset, 4).getUint32(0), 0);
  assert.equal(new DataView(second.buffer, second.byteOffset, 4).getUint32(0), 1);
});

async function authenticatedCustomFrame(keys, transferId, sequence, noncePrefix, nonceSequence) {
  const encoder = new TextEncoder();
  const idBytes = encoder.encode(transferId);
  const header = new Uint8Array(4);
  new DataView(header.buffer).setUint32(0, sequence, false);
  const nonce = new Uint8Array(12);
  nonce.set(noncePrefix, 0);
  new DataView(nonce.buffer).setUint32(8, nonceSequence, false);
  const plaintext = new Uint8Array([1, 7, 8, 9]);
  const aad = new Uint8Array(idBytes.length + header.length);
  aad.set(idBytes);
  aad.set(header, idBytes.length);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
    keys.toReceiverAes,
    plaintext,
  ));
  const macInput = new Uint8Array(idBytes.length + header.length + nonce.length + encrypted.length);
  let offset = 0;
  for (const part of [idBytes, header, nonce, encrypted]) {
    macInput.set(part, offset);
    offset += part.length;
  }
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', keys.toReceiverHmac, macInput));
  const frame = new Uint8Array(header.length + nonce.length + encrypted.length + hmac.length);
  offset = 0;
  for (const part of [header, nonce, encrypted, hmac]) {
    frame.set(part, offset);
    offset += part.length;
  }
  return frame;
}

test('authenticated frame with nonce suffix different from sequence is rejected', async () => {
  const transferId = 'nonce-sequence-test';
  const keys = await deriveKeys(random(32), random(32));
  const receiver = pair(keys, transferId).receiver;
  const frame = await authenticatedCustomFrame(keys, transferId, 0, random(8), 9);
  await assert.rejects(() => receiver.open(frame), /Nonce\/sequence mismatch/);
});

test('authenticated frame with changed nonce prefix inside a session is rejected', async () => {
  const transferId = 'nonce-prefix-test';
  const keys = await deriveKeys(random(32), random(32));
  const c = pair(keys, transferId);
  const first = await c.sender.seal(1, new Uint8Array([1]));
  await c.receiver.open(first);
  const second = await authenticatedCustomFrame(keys, transferId, 1, random(8), 1);
  await assert.rejects(() => c.receiver.open(second), /Nonce prefix changed/);
});

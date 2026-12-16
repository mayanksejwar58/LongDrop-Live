// Browser-side SIP demonstration: SHA-256, HMAC-SHA-256 and AES-GCM tamper tests.
import { random, deriveKeys, createCipher, sha256, equalBytes } from './crypto.js';

const output = document.getElementById('log');
const log = (text, kind = 'info') => {
  const line = document.createElement('div');
  line.className = `log-line ${kind}`;
  line.textContent = text;
  output.append(line);
};

function makePair(keys, transferId = 'demo-room') {
  const sender = createCipher(
    keys.toReceiverAes, keys.toSenderAes,
    keys.toReceiverHmac, keys.toSenderHmac,
    transferId,
  );
  const receiver = createCipher(
    keys.toSenderAes, keys.toReceiverAes,
    keys.toSenderHmac, keys.toReceiverHmac,
    transferId,
  );
  return { sender, receiver };
}

async function rejected(label, promise, expectedText) {
  try {
    await promise;
    log(`${label}: FAILED - modified frame was accepted`, 'bad');
  } catch (error) {
    const passed = !expectedText || error.message.includes(expectedText);
    log(`${label}: ${passed ? 'PASS - rejected' : 'REJECTED, but for unexpected reason'} (${error.message})`, passed ? 'good' : 'bad');
  }
}

async function run() {
  const secret = random(32);
  const salt = random(32);
  const keys = await deriveKeys(secret, salt);
  const { sender, receiver } = makePair(keys);
  const message = new TextEncoder().encode('LongDrop integrity demonstration');
  const digest = await sha256(message);
  log(`SHA-256 digest generated: ${digest.length} bytes`, 'good');
  const changedMessage = message.slice();
  changedMessage[0] ^= 0x01;
  const changedDigest = await sha256(changedMessage);
  log(`Changed file chunk produces a different SHA-256 digest: ${!equalBytes(digest, changedDigest) ? 'PASS' : 'FAILED'}`, !equalBytes(digest, changedDigest) ? 'good' : 'bad');

  const frame = await sender.seal(1, message);
  const opened = await receiver.open(frame);
  log(`Valid frame: PASS - ${new TextDecoder().decode(opened.payload)}`, 'good');

  await rejected('Replay test', receiver.open(frame), 'Replay/order check');

  const tamperPair = makePair(keys);
  const tamperFrame = await tamperPair.sender.seal(1, message);
  tamperFrame[20] ^= 0x01;
  await rejected('Modified ciphertext test', tamperPair.receiver.open(tamperFrame), 'HMAC-SHA-256 verification failed');

  const wrongKeys = await deriveKeys(random(32), salt);
  const wrongPair = {
    sender: makePair(keys).sender,
    receiver: makePair(wrongKeys).receiver,
  };
  const wrongKeyFrame = await wrongPair.sender.seal(0, new TextEncoder().encode('secret control message'));
  await rejected('Changed secret-key test', wrongPair.receiver.open(wrongKeyFrame), 'HMAC-SHA-256 verification failed');

  log('Conclusion: SHA-256 checks chunk content; HMAC-SHA-256 authenticates encrypted frames; AES-256-GCM provides encryption plus an authentication tag.', 'info');
}

run().catch((error) => log(`Test lab error: ${error.message}`, 'bad'));

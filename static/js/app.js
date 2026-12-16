// Application coordinator: sender invitation, receiver redemption, WebRTC and transfer modules.
import { random, toB64, fromB64 } from './crypto.js';
import { connectSignaling } from './signaling.js';
import { createPeer } from './peer.js';
import { secureChannel } from './channel.js';
import { createSender } from './sender.js';
import { createReceiver } from './receiver.js';
import {
  $, show, setStatus, setConnection, setEncryption,
  setHmacStatus, setShaStatus, setTamper,
} from './ui.js';

// New links use #receive.<room-id>.<secret>. The marker remains present even
// when someone removes or edits the secret, so a broken receiver link is not
// mistaken for a new sender session.
const linkParts = location.hash.slice(1).split('.');
const isReceiver = linkParts[0] === 'receive';
const roomFromLink = isReceiver ? linkParts[1] : null;
const keyFromLink = isReceiver ? linkParts[2] : null;
const isSender = !isReceiver;

let transferId;
let secret;
let file;
let iceServers;
let signaling;
let peer;
let transfer;
let finished = false;
let invitationRedeemed = false;
let verifiedFrames = 0;

function complete() {
  finished = true;
  if (isSender) signaling?.close();
  setStatus('Transfer completed. This one-time invitation cannot be redeemed again.');
}

function stop(text, integrityFailure = false) {
  if (finished) return;
  finished = true;
  setStatus(text);
  show('start', false);
  show('accept', false);
  if (integrityFailure) {
    setEncryption('REJECTED - authentication failed');
    setHmacStatus('FAILED - frame was not accepted');
    setTamper('INTEGRITY ALERT: wrong secret key, modified ciphertext, invalid HMAC, or replayed frame detected. Transfer aborted; unauthenticated data was not written.');
  }
  transfer?.abort?.();
  peer?.close();
  if (isReceiver) signaling?.close();
}

function isIntegrityError(error) {
  return /HMAC|AES-256-GCM|authentication|SHA-256|tamper|replay|out of order|modified/i.test(error?.message || '');
}

function newPeer() {
  peer?.close();
  peer = createPeer({
    iceServers,
    sendSignal: (data) => signaling.signal(data),
    onState: (state, path) => {
      setConnection(path ? `${state} (${path})` : state);
      if (state === 'failed') stop('Connection failed. This network may require a TURN relay.');
      if (state === 'disconnected') setStatus('Connection interrupted. Waiting for WebRTC to recover…');
    },
    onChannel: (dc) => {
      const current = isSender
        ? createSender(file, { onComplete: complete, onRedeem: () => signaling.redeem() })
        : createReceiver({ onComplete: complete });
      transfer = current;
      secureChannel(dc, {
        secret,
        transferId,
        isSender,
        onReady: (secure) => current.ready(secure),
        onMessage: (type, message) => current.message(type, message),
        onIntegrity: ({ hmac, aesGcm }) => {
          if (hmac) {
            verifiedFrames += 1;
            if (verifiedFrames === 1 || verifiedFrames % 128 === 0) {
              setHmacStatus(`HMAC-SHA-256 verified (${verifiedFrames} frames)`);
              if (aesGcm) setEncryption(`AES-256-GCM verified (${verifiedFrames} frames)`);
            }
          }
        },
        onError: (error) => {
          console.error(error);
          const tamper = isIntegrityError(error);
          if (tamper) {
            try { signaling?.reportIntegrityFailure(); } catch { /* peer may already be offline */ }
          }
          stop(
            tamper
              ? 'Security verification failed. Wrong key or modified/replayed data detected. Transfer stopped.'
              : `Secure channel error: ${error.message}`,
            tamper,
          );
        },
        onClose: () => {
          if (!finished) {
            if (isReceiver) {
              transfer?.peerClosedBeforeAuthentication?.();
              stop('Sender connection closed. If you already accepted, this one-time link is consumed.');
            } else {
              setStatus('Receiver disconnected. The one-time link is consumed if it was already accepted.');
              show('start', false);
            }
          }
        },
      });
    },
  });
}

async function onSignalingMessage(message) {
  if (message.type === 'error') {
    finished = true;
    setStatus(message.message);
    show('accept', false);
    show('start', false);
    if (/already been (used|redeemed)|already redeemed/i.test(message.message)) {
      setTamper('ONE-TIME LINK ALREADY USED: ask the sender to create a new invitation.');
    }
    signaling?.close();
  } else if (message.type === 'joined') {
    setStatus(isSender ? 'Invitation active. Waiting for one receiver.' : 'Connected to invitation room. Waiting for sender.');
  } else if (message.type === 'peer-joined') {
    // A failed pre-accept preview (for example, a wrong link key) does not
    // consume the invitation. Allow the sender to create a fresh peer session.
    if (isSender && !invitationRedeemed) finished = false;
    setStatus('Receiver opened the link. Establishing direct connection…');
    newPeer();
    await peer.call();
  } else if (message.type === 'redeemed') {
    invitationRedeemed = true;
    setStatus('ONE-TIME LINK REDEEMED after receiver authentication. No other receiver can use this invitation.');
    show('share', false);
  } else if (message.type === 'link-consumed') {
    setStatus('ONE-TIME LINK REDEEMED by the authenticated sender. No other receiver can use this invitation.');
  } else if (message.type === 'integrity-failure') {
    setEncryption('PEER REPORTED AN INTEGRITY FAILURE');
    setHmacStatus('Peer reports HMAC/authentication verification failed');
    stop('Peer reported a cryptographic integrity failure. Transfer stopped; do not use the received file.', true);
  } else if (message.type === 'peer-left' && finished && isReceiver) {
    signaling?.close();
  } else if (message.type === 'peer-left' && finished && isSender && message.redeemed) {
    signaling?.close();
  } else if (message.type === 'peer-left' && !finished) {
    if (isReceiver) {
      stop('Sender left. Ask for a new one-time link.');
    } else {
      peer?.close();
      show('start', false);
      setConnection('Peer disconnected');
      setStatus(message.redeemed
        ? 'Receiver disconnected after accepting. This one-time link is spent; create a new invitation.'
        : 'Receiver left before accepting. The invitation is still available; they can open the same link again.');
    }
  } else if (message.type === 'signal') {
    // A trickled ICE candidate may reach the receiver before the SDP offer.
    // Create its RTCPeerConnection early so peer.js can queue that candidate.
    if (!peer && isReceiver) newPeer();
    if (message.data.description?.type === 'offer' && !peer) newPeer();
    if (peer) await peer.handleSignal(message.data);
  }
}

function join(role) {
  signaling = connectSignaling({
    room: transferId,
    role,
    onMessage: (message) => onSignalingMessage(message).catch((error) => {
      console.error(error);
      stop(`Connection setup failed: ${error.message}`);
    }),
    onClose: () => {
      if (!finished) setStatus('Signaling connection closed. Keep both pages open and try a new link if necessary.');
    },
  });
}

async function main() {
  if (!window.isSecureContext) {
    setStatus('Secure browser features are unavailable. Open LongDrop using HTTPS or localhost.');
    return;
  }

  try {
    const response = await fetch('/config', { cache: 'no-store' });
    if (!response.ok) throw new Error('Could not load connection configuration');
    ({ iceServers } = await response.json());
  } catch (error) {
    setStatus(`Could not initialize LongDrop: ${error.message}`);
    return;
  }

  if (isReceiver) {
    transferId = roomFromLink;
    try {
      secret = fromB64(keyFromLink || '');
    } catch {
      secret = new Uint8Array();
    }
    if (!/^[A-Za-z0-9_-]{22}$/.test(transferId || '') || secret.length !== 32) {
      setStatus('Invalid or modified invitation link. The transfer secret is missing or malformed.');
      setTamper('LINK VALIDATION FAILED: the room ID or secret key was changed or truncated. Ask the sender for a new link.');
      return;
    }
    history.replaceState(null, '', location.pathname); // remove the secret from visible address bar/history entry
    setEncryption('Waiting for peer key confirmation');
    setHmacStatus('HMAC-SHA-256 verification will run on every encrypted frame');
    setShaStatus('SHA-256 chunk verification will run during transfer');
    setStatus('Joining sender. The link is consumed only after the sender verifies your encrypted Accept message.');
    join('receiver');
    return;
  }

  setStatus('Choose a file to create a one-time invitation');
  setHmacStatus('HMAC-SHA-256 frame authentication enabled');
  setShaStatus('SHA-256 per-chunk verification enabled');
  show('pick');

  $('file').onchange = () => {
    file = $('file').files?.[0];
    if (!file) return;
    transferId = toB64(random(16));
    secret = random(32);
    const link = `${location.origin}/#receive.${transferId}.${toB64(secret)}`;
    $('link').value = link;
    $('whatsapp').href = `https://wa.me/?text=${encodeURIComponent(`Join my one-time LongDrop transfer: ${link}`)}`;
    show('pick', false);
    show('share');
    setStatus('One-time invitation created. Keep this page open until the receiver accepts and transfer completes.');
    setEncryption('AES-256-GCM ready');
    join('sender');
  };

  $('copy').onclick = async () => {
    try {
      await navigator.clipboard.writeText($('link').value);
      $('copy').textContent = 'Copied';
    } catch {
      $('link').focus();
      $('link').select();
      setStatus('Select and copy the invitation link manually.');
    }
  };
}

main().catch((error) => {
  console.error(error);
  setStatus(`LongDrop failed to start: ${error.message}`);
});

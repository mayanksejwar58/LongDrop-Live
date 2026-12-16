// Application coordinator: invitation, signaling, WebRTC, cryptography and transfer UI.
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

const linkParts = location.hash.slice(1).split('.');
const isReceiver = linkParts[0] === 'receive';
const roomFromLink = isReceiver ? linkParts[1] : null;
const keyFromLink = isReceiver ? linkParts[2] : null;
const isSender = !isReceiver;

let transferId;
let secret;
let file;
let iceServers = [];
let signaling;
let peer;
let transfer;
let finished = false;
let invitationRedeemed = false;
let verifiedFrames = 0;
let disconnectTimer = null;

function hasTurnServer() {
  return iceServers.some((entry) => {
    const urls = Array.isArray(entry.urls) ? entry.urls : [entry.urls];
    return urls.some((url) => typeof url === 'string' && /^turns?:/i.test(url));
  });
}

function complete() {
  finished = true;
  clearTimeout(disconnectTimer);
  if (isSender) signaling?.close(); // completed invitations remain consumed server-side
  setStatus('Transfer completed. This one-time invitation cannot be redeemed again.');
}

function stop(text, integrityFailure = false) {
  if (finished) return;
  finished = true;
  clearTimeout(disconnectTimer);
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
  // Close both signaling sides so failed rooms are cleaned up consistently.
  signaling?.close();
}

function isIntegrityError(error) {
  return /HMAC|AES-256-GCM|authentication|SHA-256|tamper|replay|out of order|modified/i.test(error?.message || '');
}

function newPeer() {
  peer?.close();
  peer = createPeer({
    iceServers,
    sendSignal: (data) => signaling.signal(data),
    onState: (state, path, details = {}) => {
      const ice = details.iceConnectionState || 'unknown';
      const gathering = details.iceGatheringState || 'unknown';
      if (details.errorText) {
        setConnection(`ICE candidate error ${details.errorCode || ''}: ${details.errorText}`);
      } else if (path) {
        setConnection(`${state} · ${path}`);
      } else {
        setConnection(`${state} · ICE ${ice} · gathering ${gathering}`);
      }

      if (state === 'connected') {
        clearTimeout(disconnectTimer);
        disconnectTimer = null;
        if ($('progress')?.hidden) {
          setStatus(path === 'TURN relay'
            ? 'Secure connection established through TURN relay.'
            : 'Direct peer-to-peer connection established.');
        } else {
          setStatus('Connection restored. Transfer continues.');
        }
      } else if (state === 'disconnected') {
        if (!finished) {
          setStatus('Network route interrupted. WebRTC is attempting to recover; keep both browsers open.');
          if (!disconnectTimer) {
            disconnectTimer = setTimeout(() => {
              const current = peer?.getState?.();
              if (current?.connectionState === 'disconnected') {
                stop(hasTurnServer()
                  ? 'Connection did not recover. Check TURN server availability and both networks.'
                  : 'Connection did not recover. This network likely requires TURN; STUN alone cannot relay data.');
              }
            }, 12_000);
          }
        }
      } else if (state === 'failed' && !finished) {
        stop(hasTurnServer()
          ? 'WebRTC connection failed. Check TURN credentials, firewall rules and network access.'
          : 'WebRTC could not establish a route. STUN is not enough on this network; configure a TURN relay.');
      } else if (state === 'connecting' || ice === 'checking') {
        setStatus('Finding a network route between devices…');
      }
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
            if (isReceiver) transfer?.peerClosedBeforeAuthentication?.();
            stop(isReceiver
              ? 'Sender connection closed. If you already accepted, this one-time link is consumed.'
              : 'Receiver connection closed. If the invitation was already accepted, create a new link.');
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
    setStatus(isSender ? 'Invitation active. Waiting for one receiver.' : 'Joined invitation. Waiting for sender…');
  } else if (message.type === 'peer-joined') {
    if (isSender && !invitationRedeemed) finished = false;
    setStatus('Receiver opened the link. Negotiating a direct WebRTC connection…');
    newPeer();
    await peer.call();
  } else if (message.type === 'redeemed') {
    invitationRedeemed = true;
    setStatus('ONE-TIME LINK REDEEMED after receiver authentication.');
    show('share', false);
  } else if (message.type === 'link-consumed') {
    setStatus('One-time invitation redeemed by the authenticated sender.');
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
    // ICE candidates may arrive before SDP. Create the receiver peer early so
    // peer.js can queue candidates until the remote description is installed.
    if (!peer && isReceiver) newPeer();
    if (message.data?.description?.type === 'offer' && !peer) newPeer();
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
      if (!finished) setStatus('Signaling server disconnected. Refresh and create a new invitation if this continues.');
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
    if (!Array.isArray(iceServers) || !iceServers.length) throw new Error('No STUN/TURN configuration was returned');
  } catch (error) {
    setStatus(`Could not initialize LongDrop: ${error.message}`);
    return;
  }

  if (isReceiver) {
    transferId = roomFromLink;
    try { secret = fromB64(keyFromLink || ''); }
    catch { secret = new Uint8Array(); }
    if (!/^[A-Za-z0-9_-]{22}$/.test(transferId || '') || secret.length !== 32) {
      setStatus('Invalid or modified invitation link. The transfer secret is missing or malformed.');
      setTamper('LINK VALIDATION FAILED: the room ID or secret key was changed or truncated. Ask the sender for a new link.');
      return;
    }
    history.replaceState(null, '', location.pathname);
    setEncryption('Waiting for peer key confirmation');
    setHmacStatus('HMAC-SHA-256 verification will run on every encrypted frame');
    setShaStatus('SHA-256 chunk verification will run during transfer');
    setConnection('Connecting to signaling server…');
    setStatus('Joining sender. The one-time link is consumed only after authenticated acceptance.');
    join('receiver');
    return;
  }

  setStatus('Choose a file to create a one-time invitation');
  setHmacStatus('HMAC-SHA-256 frame authentication enabled');
  setShaStatus('SHA-256 per-chunk verification enabled');
  setConnection('Ready');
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
    setStatus('One-time invitation created. Keep this page open until the transfer completes.');
    setEncryption('AES-256-GCM ready');
    setConnection('Connecting to signaling server…');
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

// Part B practice page: two tabs connect and say hello. No files, no encryption.
import { connectSignaling } from './signaling.js';
import { createPeer } from './peer.js';

const log = (text) => (document.getElementById('log').textContent += text + '\n');
const role = location.hash === '#receiver' ? 'receiver' : 'sender';
const room = 'T'.repeat(22);
let peer;

const { iceServers } = await (await fetch('/config')).json();
const newPeer = () => createPeer({
  iceServers,
  sendSignal: (data) => signaling.signal(data),
  onState: (state, path) => log(`connection: ${state} ${path}`),
  onChannel: (dc) => {
    dc.onopen = () => dc.send(`hello from ${role}`);
    dc.onmessage = (event) => log(`got: ${event.data}`);
  },
});

const signaling = connectSignaling({
  room, role,
  onClose: () => log('server connection closed'),
  async onMessage(message) {
    log(`server: ${message.type}`);
    if (message.type === 'peer-joined') { peer = newPeer(); await peer.call(); }
    if (message.type === 'signal') {
      if (message.data.description?.type === 'offer') peer = newPeer();
      await peer.handleSignal(message.data);
    }
  },
});

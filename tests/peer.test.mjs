import test from 'node:test';
import assert from 'node:assert/strict';

class FakeRTCPeerConnection {
  constructor(config) {
    FakeRTCPeerConnection.lastInstance = this;
    this.config = config;
    this.connectionState = 'new';
    this.calls = [];
    this.localDescription = null;
    this.onicecandidate = null;
    this.ondatachannel = null;
    this.onconnectionstatechange = null;
  }
  createDataChannel(label, options) {
    this.calls.push(['createDataChannel', label, options]);
    return { label, options };
  }
  async setLocalDescription() {
    this.calls.push(['setLocalDescription']);
    this.localDescription = { type: 'answer-or-offer', sdp: 'fake' };
  }
  async setRemoteDescription(description) {
    this.calls.push(['setRemoteDescription', description.type]);
  }
  async addIceCandidate(candidate) {
    this.calls.push(['addIceCandidate', candidate.candidate]);
  }
  async getStats() { return new Map(); }
  close() { this.calls.push(['close']); this.connectionState = 'closed'; }
}

globalThis.RTCPeerConnection = FakeRTCPeerConnection;
const { createPeer } = await import('../static/js/peer.js');

test('ICE candidates that arrive before SDP are queued and flushed after remote description', async () => {
  let instance;
  const peer = createPeer({
    iceServers: [],
    sendSignal: () => {},
    onChannel: () => {},
    onState: () => {},
  });
  instance = FakeRTCPeerConnection.lastInstance;
  await peer.handleSignal({ candidate: { candidate: 'candidate-1' } });
  assert.deepEqual(instance.calls, []);

  await peer.handleSignal({ description: { type: 'offer', sdp: 'remote-offer' } });
  assert.deepEqual(instance.calls, [
    ['setRemoteDescription', 'offer'],
    ['addIceCandidate', 'candidate-1'],
    ['setLocalDescription'],
  ]);

  await peer.handleSignal({ candidate: { candidate: 'candidate-2' } });
  assert.deepEqual(instance.calls.at(-1), ['addIceCandidate', 'candidate-2']);
  peer.close();
});

test('sender creates an ordered DataChannel before publishing the offer', async () => {
  const order = [];
  const peer = createPeer({
    iceServers: [],
    sendSignal: (message) => order.push(['signal', message.description?.type]),
    onChannel: () => order.push(['channel']),
    onState: () => {},
  });
  await peer.call();
  const instance = FakeRTCPeerConnection.lastInstance;
  assert.deepEqual(instance.calls.slice(0, 2), [
    ['createDataChannel', 'file', { ordered: true }],
    ['setLocalDescription'],
  ]);
  assert.deepEqual(order, [['channel'], ['signal', 'answer-or-offer']]);
  peer.close();
});


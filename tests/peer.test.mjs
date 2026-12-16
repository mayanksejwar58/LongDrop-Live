import test from 'node:test';
import assert from 'node:assert/strict';

class FakeRTCPeerConnection {
  constructor(config) {
    FakeRTCPeerConnection.lastInstance = this;
    this.config = config;
    this.connectionState = 'new';
    this.iceConnectionState = 'new';
    this.iceGatheringState = 'new';
    this.signalingState = 'stable';
    this.calls = [];
    this.localDescription = null;
  }
  createDataChannel(label, options) {
    this.calls.push(['createDataChannel', label, options]);
    return { label, options };
  }
  async createOffer() {
    this.calls.push(['createOffer']);
    return { type: 'offer', sdp: 'fake-offer' };
  }
  async createAnswer() {
    this.calls.push(['createAnswer']);
    return { type: 'answer', sdp: 'fake-answer' };
  }
  async setLocalDescription(description) {
    this.calls.push(['setLocalDescription', description.type]);
    this.localDescription = description;
  }
  async setRemoteDescription(description) {
    this.calls.push(['setRemoteDescription', description.type]);
    this.signalingState = description.type === 'offer' ? 'have-remote-offer' : 'stable';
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
  const peer = createPeer({ iceServers: [], sendSignal: () => {}, onChannel: () => {}, onState: () => {} });
  const instance = FakeRTCPeerConnection.lastInstance;
  await peer.handleSignal({ candidate: { candidate: 'candidate-1' } });
  assert.deepEqual(instance.calls, []);

  await peer.handleSignal({ description: { type: 'offer', sdp: 'remote-offer' } });
  assert.deepEqual(instance.calls, [
    ['setRemoteDescription', 'offer'],
    ['addIceCandidate', 'candidate-1'],
    ['createAnswer'],
    ['setLocalDescription', 'answer'],
  ]);

  await peer.handleSignal({ candidate: { candidate: 'candidate-2' } });
  assert.deepEqual(instance.calls.at(-1), ['addIceCandidate', 'candidate-2']);
  peer.close();
});

test('sender creates an ordered DataChannel before creating and publishing an offer', async () => {
  const order = [];
  const peer = createPeer({
    iceServers: [{ urls: 'stun:example.test' }],
    sendSignal: (message) => order.push(['signal', message.description?.type]),
    onChannel: () => order.push(['channel']),
    onState: () => {},
  });
  await peer.call();
  const instance = FakeRTCPeerConnection.lastInstance;
  assert.deepEqual(instance.calls.slice(0, 3), [
    ['createDataChannel', 'file', { ordered: true }],
    ['createOffer'],
    ['setLocalDescription', 'offer'],
  ]);
  assert.deepEqual(order, [['channel'], ['signal', 'offer']]);
  assert.equal(instance.config.iceCandidatePoolSize, 4);
  peer.close();
});

// WebSocket signaling only: join a room, relay WebRTC setup data, redeem a link.
// File bytes and the decryption secret never pass through this socket.
export function connectSignaling({ room, role, onMessage, onClose }) {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${scheme}://${location.host}/ws`);
  let queue = Promise.resolve();
  let pendingRedeem = null;

  ws.onopen = () => ws.send(JSON.stringify({ type: 'join', room, role }));
  ws.onmessage = (event) => {
    queue = queue.then(async () => {
      const message = JSON.parse(event.data);
      if (message.type === 'redeemed' && pendingRedeem) {
        clearTimeout(pendingRedeem.timer);
        pendingRedeem.resolve(message);
        pendingRedeem = null;
      } else if (message.type === 'error' && pendingRedeem) {
        clearTimeout(pendingRedeem.timer);
        pendingRedeem.reject(new Error(message.message || 'One-time link redemption failed'));
        pendingRedeem = null;
      }
      await onMessage(message);
    }).catch((error) => {
      console.error('LongDrop signaling message error:', error);
    });
  };
  ws.onclose = () => {
    if (pendingRedeem) {
      clearTimeout(pendingRedeem.timer);
      pendingRedeem.reject(new Error('Signaling connection closed during link redemption'));
      pendingRedeem = null;
    }
    onClose?.();
  };

  function send(message) {
    if (ws.readyState !== WebSocket.OPEN) throw new Error('Signaling server is not connected');
    ws.send(JSON.stringify(message));
  }

  return {
    signal: (data) => send({ type: 'signal', data }),
    reportIntegrityFailure: () => send({ type: 'integrity-failure' }),
    redeem: () => new Promise((resolve, reject) => {
      if (role !== 'sender') return reject(new Error('Only the sender can redeem this link')); 
      if (pendingRedeem) return reject(new Error('A redemption request is already pending'));
      if (ws.readyState !== WebSocket.OPEN) return reject(new Error('Signaling connection is not ready'));
      const timer = setTimeout(() => {
        pendingRedeem = null;
        reject(new Error('Timed out while redeeming the one-time link'));
      }, 15000);
      pendingRedeem = { resolve, reject, timer };
      send({ type: 'redeem' });
    }),
    close: () => ws.close(),
  };
}

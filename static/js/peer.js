// The direct browser-to-browser connection (WebRTC).
// ICE candidates can arrive before the remote SDP is installed. Queue them
// until setRemoteDescription() has completed, then add them in arrival order.
export function createPeer({ iceServers, sendSignal, onChannel, onState }) {
  const pc = new RTCPeerConnection({ iceServers });
  const pendingCandidates = [];
  let remoteDescriptionReady = false;
  let closed = false;

  pc.onicecandidate = (event) => {
    if (event.candidate && !closed) sendSignal({ candidate: event.candidate });
  };
  pc.ondatachannel = (event) => onChannel(event.channel);
  pc.onconnectionstatechange = async () => {
    const state = pc.connectionState;
    const path = state === 'connected' ? await route(pc) : '';
    if (!closed) onState(state, path);
  };

  async function flushCandidates() {
    while (pendingCandidates.length && remoteDescriptionReady && !closed) {
      const candidate = pendingCandidates.shift();
      await pc.addIceCandidate(candidate);
    }
  }

  return {
    // Sender only: create the data channel and make the offer.
    async call() {
      onChannel(pc.createDataChannel('file', { ordered: true }));
      await pc.setLocalDescription();
      sendSignal({ description: pc.localDescription });
    },

    async handleSignal({ description, candidate }) {
      if (closed) return;

      if (description) {
        await pc.setRemoteDescription(description);
        remoteDescriptionReady = true;
        await flushCandidates();

        if (description.type === 'offer') {
          await pc.setLocalDescription(); // creates the answer
          sendSignal({ description: pc.localDescription });
        }
      } else if (candidate) {
        if (!remoteDescriptionReady) {
          pendingCandidates.push(candidate);
        } else {
          await pc.addIceCandidate(candidate);
        }
      }
    },

    close() {
      closed = true;
      pendingCandidates.length = 0;
      pc.close();
    },
  };
}

// Is the selected path direct or through a TURN relay?
async function route(pc) {
  try {
    const stats = await pc.getStats();
    for (const item of stats.values()) {
      if (item.type === 'transport' && item.selectedCandidatePairId) {
        const pair = stats.get(item.selectedCandidatePairId);
        const relayed = [pair?.localCandidateId, pair?.remoteCandidateId]
          .some((id) => id && stats.get(id)?.candidateType === 'relay');
        return relayed ? 'through TURN relay' : 'direct';
      }
    }
  } catch {
    // The connection can be valid even when route statistics are unavailable.
  }
  return '';
}

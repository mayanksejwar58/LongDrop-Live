// WebRTC connection manager with explicit offer/answer creation, ICE diagnostics,
// and safe queuing of candidates that arrive before the remote description.
export function createPeer({ iceServers, sendSignal, onChannel, onState }) {
  const pc = new RTCPeerConnection({
    iceServers,
    iceCandidatePoolSize: 4,
    bundlePolicy: 'max-bundle',
  });

  const pendingCandidates = [];
  let remoteDescriptionReady = false;
  let closed = false;
  let reportBusy = false;

  async function reportState(source) {
    if (closed || reportBusy) return;
    reportBusy = true;
    try {
      const routeInfo = pc.connectionState === 'connected' ? await getSelectedRoute(pc) : null;
      if (!closed) {
        onState?.(pc.connectionState, routeInfo?.path || '', {
          source,
          iceConnectionState: pc.iceConnectionState,
          iceGatheringState: pc.iceGatheringState,
          signalingState: pc.signalingState,
          localCandidateType: routeInfo?.localCandidateType || '',
          remoteCandidateType: routeInfo?.remoteCandidateType || '',
        });
      }
    } finally {
      reportBusy = false;
    }
  }

  pc.onicecandidate = (event) => {
    if (event.candidate && !closed) {
      try {
        sendSignal({ candidate: event.candidate });
      } catch (error) {
        onState?.(pc.connectionState, '', { source: 'signaling-send', error: error.message });
      }
    }
  };

  pc.onicecandidateerror = (event) => {
    onState?.(pc.connectionState, '', {
      source: 'ice-candidate-error',
      iceConnectionState: pc.iceConnectionState,
      iceGatheringState: pc.iceGatheringState,
      errorCode: event.errorCode,
      errorText: event.errorText || 'ICE candidate gathering error',
      url: event.url || '',
    });
  };

  pc.ondatachannel = (event) => onChannel(event.channel);
  pc.onconnectionstatechange = () => { void reportState('connection'); };
  pc.oniceconnectionstatechange = () => { void reportState('ice'); };
  pc.onicegatheringstatechange = () => { void reportState('gathering'); };
  pc.onsignalingstatechange = () => { void reportState('signaling'); };

  async function flushCandidates() {
    while (pendingCandidates.length && remoteDescriptionReady && !closed) {
      const candidate = pendingCandidates.shift();
      await pc.addIceCandidate(candidate);
    }
  }

  return {
    // The sender creates the ordered, reliable DataChannel and publishes an offer.
    async call() {
      if (closed) throw new Error('Peer connection is already closed');
      onChannel(pc.createDataChannel('file', { ordered: true }));
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      sendSignal({ description: pc.localDescription });
      await reportState('offer-created');
    },

    async handleSignal({ description, candidate }) {
      if (closed) return;

      if (description) {
        await pc.setRemoteDescription(description);
        remoteDescriptionReady = true;
        await flushCandidates();

        if (description.type === 'offer') {
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          sendSignal({ description: pc.localDescription });
        }
        await reportState('remote-description');
      }

      if (candidate) {
        if (!remoteDescriptionReady) pendingCandidates.push(candidate);
        else await pc.addIceCandidate(candidate);
      }
    },

    getState() {
      return {
        connectionState: pc.connectionState,
        iceConnectionState: pc.iceConnectionState,
        iceGatheringState: pc.iceGatheringState,
        signalingState: pc.signalingState,
      };
    },

    close() {
      if (closed) return;
      closed = true;
      pendingCandidates.length = 0;
      pc.onicecandidate = null;
      pc.onicecandidateerror = null;
      pc.ondatachannel = null;
      pc.onconnectionstatechange = null;
      pc.oniceconnectionstatechange = null;
      pc.onicegatheringstatechange = null;
      pc.onsignalingstatechange = null;
      try { pc.close(); } catch { /* already closed */ }
    },
  };
}

async function getSelectedRoute(pc) {
  try {
    const stats = await pc.getStats();
    for (const item of stats.values()) {
      if (item.type !== 'transport' || !item.selectedCandidatePairId) continue;
      const pair = stats.get(item.selectedCandidatePairId);
      if (!pair) continue;
      const local = stats.get(pair.localCandidateId);
      const remote = stats.get(pair.remoteCandidateId);
      const relayed = local?.candidateType === 'relay' || remote?.candidateType === 'relay';
      return {
        path: relayed ? 'TURN relay' : 'direct P2P',
        localCandidateType: local?.candidateType || '',
        remoteCandidateType: remote?.candidateType || '',
      };
    }
  } catch {
    // Route statistics are diagnostic only; they must not break a valid connection.
  }
  return { path: 'connected (route details unavailable)' };
}

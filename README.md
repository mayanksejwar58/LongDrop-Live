# LongDrop Live v2.1

**Purpose:** direct browser-to-browser large-file transfer with one-time invitations, AES-256-GCM encryption, SHA-256 chunk checks, HMAC-SHA-256 frame authentication, and live sender/receiver progress.

## Architecture

- **Python FastAPI:** serves the frontend and a small WebSocket signaling service. It stores only temporary room state (room ID, sender/receiver socket references, one-time redemption flag and expiry). It never receives the file, encryption secret, AES keys, HMAC keys or file chunks.
- **WebRTC:** connects sender and receiver browsers. `RTCDataChannel` carries binary encrypted frames directly when possible. STUN helps discover a route; TURN/coturn relays encrypted packets when a direct route cannot be established.
- **Browser Web Crypto API:** derives directional keys using HKDF-SHA-256, encrypts each message frame using AES-256-GCM, adds a separate HMAC-SHA-256 tag, and verifies a SHA-256 digest for each file chunk.
- **One-time invitations:** a receiver can preview the invitation, but redemption happens only after they choose a save destination and click **Accept and save**. That Accept travels over the encrypted WebRTC channel. The sender verifies HMAC and AES-GCM first, then asks the Python signaling server to atomically mark the invitation used. A room-ID-only client cannot redeem the link. The in-memory used-link tombstone remains until expiry (2 hours by default).

## Security model

- Link format: `https://your-domain/#receive.<room-id>.<secret>`.
- The room ID is public routing information; the 32-byte secret is in the URL fragment. Browsers do not include the fragment in HTTP requests or WebSocket URLs.
- The full link is a bearer secret. Share it only with the intended person over a trusted private channel. Anyone who gets the complete link may attempt to connect and redeem it; the first authenticated receiver accepted by the sender consumes it.
- Direction-specific AES and HMAC keys are derived from the shared secret and fresh salts. AES and HMAC use different HKDF context labels and therefore different keys.
- Each application frame is authenticated with HMAC-SHA-256 and encrypted/authenticated with AES-256-GCM. Each directional key gets a random 8-byte nonce prefix; the final 4 nonce bytes are the monotonically increasing frame sequence. This guarantees a unique 96-bit nonce per frame under that key. Never reset or reuse a sequence number with the same key.
- Each file chunk carries a SHA-256 digest inside the encrypted payload. The receiver recomputes and checks it before writing the bytes.
- The receiver verifies HMAC before attempting AES-GCM decryption, then verifies the sequence number and SHA-256 chunk digest. Failed verification aborts the transfer and displays an integrity alert.
- AES-GCM already provides authenticated encryption. The separate HMAC is included as an explicit SIP demonstration using a distinct derived key; it is additional defense-in-depth and educationally visible, not a replacement for AES-GCM.
- HMAC is a shared-secret MAC, not a public-key digital signature and not non-repudiation.
- If the secret key is changed, the application can detect that authentication fails. It cannot cryptographically distinguish an incorrect key from deliberate key tampering, so the UI accurately reports **wrong key or tampering detected**.

## Requirements

- Python 3.10+
- `uv` (recommended) or `pip`
- Current Chrome or Edge for desktop large-file save-to-disk support
- HTTPS for access from phones and other LAN devices (or localhost on the same PC)

## Windows setup with uv

```powershell
cd path\to\longdrop-live
uv venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -r requirements.txt
```

Start the server (single process; room state is in memory):

```powershell
uv run --python .venv\Scripts\python.exe uvicorn server.main:app --host 127.0.0.1 --port 8000
```

On Windows CMD, you can also start the app with `start.cmd`. It checks dependencies and starts one server process.

Open `http://127.0.0.1:8000` on the same PC. For two-device testing, serve the same application over HTTPS. The Python server does not store files.

## Run tests

Python server and room lifecycle tests:

```powershell
uv run --python .venv\Scripts\python.exe -m pytest -q
```

Browser cryptography and WebRTC peer-logic tests (Node.js 20+):

```powershell
npm run test:browser
```

The browser-independent tests cover valid encryption, SHA-256 digest length, modified-frame rejection, wrong-key rejection, replay rejection, unique nonces, ICE-candidate queuing and ordered DataChannel creation.

Python chunk lab:

```powershell
uv run --python .venv\Scripts\python.exe python tools/chunk_lab.py
```

Browser demonstration lab:

Open `/static/crypto-test.html` from the running app.

## Important implementation limits

- A one-time invitation is consumed only after the sender receives the receiver's Accept over the secure channel, verifies HMAC + AES-GCM, and redeems the room with the signaling server. Previewing the link does not consume it.
- If a receiver accepts and then disconnects, the link remains consumed. The sender must create a new invitation. Resume-after-disconnect is not implemented in this version.
- A server restart clears the in-memory rooms; both users must create a fresh invitation.
- Only one receiver is allowed per invitation.
- TURN is needed for networks where direct WebRTC connectivity fails. Without a TURN server, some mobile carrier/Wi-Fi combinations will not connect. The optional coturn REST credential format uses HMAC-SHA-1 as specified by that TURN mechanism; LongDrop application frames use HMAC-SHA-256.
- The browser sender tab must remain open and the sender must keep the selected file available during transfer.
- Large-file receiver saving uses the File System Access API when supported. Browsers without it fall back to memory and are limited to 500 MiB. For multi-gigabyte receive tests, use desktop Chrome or Edge.
- Mobile operating systems may suspend a browser tab when the screen locks or another app is opened.
- The signaling server keeps room state in memory and must run as a single worker/process. A restart clears active invitations.
- This is a student project prototype, not a professionally audited production security product.

See `THREE_PHASE_TEST_PLAN.md` for the exact build and testing sequence.

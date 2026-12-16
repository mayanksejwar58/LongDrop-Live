"""Python learning lab for the browser's chunk-security design.

Run: uv run --python .venv/Scripts/python.exe python tools/chunk_lab.py

This lab demonstrates SHA-256 per-chunk checks, HMAC-SHA-256 over each
encrypted frame, and AES-256-GCM authenticated encryption. Production browser
transfers use the corresponding Web Crypto API implementation in static/js/.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CHUNK_BYTES = 32 * 1024
HEADER_BYTES = 4
NONCE_BYTES = 12
HMAC_BYTES = 32


def seal_chunk(aes: AESGCM, hmac_key: bytes, transfer_id: bytes, nonce_prefix: bytes, index: int, data: bytes) -> bytes:
    header = struct.pack(">I", index)
    nonce = nonce_prefix + struct.pack(">I", index)
    aad = transfer_id + header
    digest = hashlib.sha256(data).digest()
    encrypted = aes.encrypt(nonce, digest + data, aad)
    mac_input = transfer_id + header + nonce + encrypted
    tag = hmac.new(hmac_key, mac_input, hashlib.sha256).digest()
    return header + nonce + encrypted + tag


def open_chunk(
    aes: AESGCM, hmac_key: bytes, transfer_id: bytes, expected_index: int, frame: bytes
) -> bytes:
    minimum = HEADER_BYTES + NONCE_BYTES + 16 + HMAC_BYTES + 32
    if len(frame) < minimum:
        raise ValueError("truncated frame")

    header = frame[:HEADER_BYTES]
    nonce = frame[HEADER_BYTES:HEADER_BYTES + NONCE_BYTES]
    encrypted = frame[HEADER_BYTES + NONCE_BYTES:-HMAC_BYTES]
    received_tag = frame[-HMAC_BYTES:]
    expected_tag = hmac.new(
        hmac_key, transfer_id + header + nonce + encrypted, hashlib.sha256
    ).digest()
    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("HMAC-SHA-256 verification failed: frame changed or wrong key")

    index = struct.unpack(">I", header)[0]
    if index != expected_index:
        raise ValueError(f"replay/order failure: expected {expected_index}, got {index}")

    plaintext = aes.decrypt(nonce, encrypted, transfer_id + header)
    digest, data = plaintext[:32], plaintext[32:]
    if not hmac.compare_digest(digest, hashlib.sha256(data).digest()):
        raise ValueError("SHA-256 chunk digest mismatch")
    return data


def main() -> None:
    aes = AESGCM.generate_key(bit_length=256)
    cipher = AESGCM(aes)
    hmac_key = os.urandom(32)  # separate key, never reuse the AES key
    transfer_id = os.urandom(16)
    original = os.urandom(5 * CHUNK_BYTES + 123)

    nonce_prefix = os.urandom(8)
    frames = [
        seal_chunk(cipher, hmac_key, transfer_id, nonce_prefix, i, original[p:p + CHUNK_BYTES])
        for i, p in enumerate(range(0, len(original), CHUNK_BYTES))
    ]
    rebuilt = b"".join(
        open_chunk(cipher, hmac_key, transfer_id, i, frame)
        for i, frame in enumerate(frames)
    )
    print(f"{len(frames)} chunks rebuilt correctly: {rebuilt == original}")

    damaged = bytearray(frames[0])
    damaged[-HMAC_BYTES - 1] ^= 1
    try:
        open_chunk(cipher, hmac_key, transfer_id, 0, bytes(damaged))
        print("modified frame -> ACCEPTED (BUG)")
    except (InvalidTag, ValueError) as error:
        print(f"modified frame -> REJECTED ({error})")

    try:
        open_chunk(cipher, hmac_key, transfer_id, 1, frames[0])
        print("replayed/out-of-order frame -> ACCEPTED (BUG)")
    except (InvalidTag, ValueError) as error:
        print(f"replayed/out-of-order frame -> REJECTED ({error})")

    # Construct a frame whose AES-GCM and HMAC are valid but whose encrypted
    # SHA-256 digest belongs to different file bytes. This isolates the
    # per-chunk digest check from the frame-authentication checks.
    bad_index = len(frames) + 10
    header = struct.pack(">I", bad_index)
    nonce = nonce_prefix + struct.pack(">I", bad_index)
    altered_data = b"changed bytes with a stale digest"
    stale_digest = hashlib.sha256(original[:CHUNK_BYTES]).digest()
    encrypted = cipher.encrypt(nonce, stale_digest + altered_data, transfer_id + header)
    mac_input = transfer_id + header + nonce + encrypted
    valid_hmac = hmac.new(hmac_key, mac_input, hashlib.sha256).digest()
    digest_mismatch_frame = header + nonce + encrypted + valid_hmac
    try:
        open_chunk(cipher, hmac_key, transfer_id, bad_index, digest_mismatch_frame)
        print("stale SHA-256 digest -> ACCEPTED (BUG)")
    except (InvalidTag, ValueError) as error:
        print(f"stale SHA-256 digest -> REJECTED ({error})")


if __name__ == "__main__":
    main()

"""Cryptographic client implementing Project Armadillo v2 post-quantum protocol."""

from __future__ import annotations

import hashlib
import hmac
import os
import queue
import secrets
import socket
import struct
import threading
import time
from collections.abc import Callable
from enum import IntEnum
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = 0x02
MIN_PACKET_SIZE = 15  # 1B version + 1B msg_type + 1B flags + 4B epoch + 8B seq
HEADER_STRUCT = struct.Struct(">BBBIQ")
U16_STRUCT = struct.Struct(">H")
U32_STRUCT = struct.Struct(">I")

X25519_PUB_LEN = 32
MLKEM768_PUB_LEN = 1184
MLKEM768_CT_LEN = 1088
MLDSA65_PUB_LEN = 1952
MLDSA65_PRIV_SEED_LEN = 32
HANDSHAKE_NONCE_LEN = 32
AES_GCM_NONCE_LEN = 12

MAX_PACKET_SIZE = 16 * 1024 * 1024  # 16 MB maximum message payload guard
DEFAULT_REKEY_INTERVAL = 20
PADDING_BUCKETS = (256, 1024, 4096, 16384, 65536)
LARGE_BUCKET_STEP = 65536
FLAG_PADDED = 0x01

EXPERIMENTAL_WARNING = (
    "WARNING: Project Armadillo is an experimental research prototype and has not "
    "undergone an independent cryptographic audit. Do not rely on it for life-safety "
    "or production high-assurance communications."
)


class ProtocolVersionError(ValueError):
    """Raised when an incoming frame does not match protocol version 0x02."""


class AuthenticationError(ValueError):
    """Raised when ML-DSA-65 signature or peer key verification fails."""


class ReplayError(ValueError):
    """Raised when a replayed or out-of-order epoch/sequence frame is detected."""


class PaddingError(ValueError):
    """Raised when a decrypted payload has a malformed inner padding envelope."""


class MsgType(IntEnum):
    """Version 2 wire protocol message types."""

    HELLO_INIT = 0x01
    HELLO_RESP = 0x02
    DATA = 0x03
    REKEY_KEM_INIT = 0x04
    REKEY_KEM_RESP = 0x05


def pack_v2_frame(
    msg_type: MsgType,
    payload: bytes,
    *,
    epoch: int = 0,
    seq: int = 0,
    flags: int = 0,
) -> bytes:
    """Build a versioned v2 frame (header + payload) without outer TCP length prefix."""
    header = HEADER_STRUCT.pack(PROTOCOL_VERSION, int(msg_type), flags, epoch, seq)
    return header + payload


def unpack_v2_frame(frame: bytes) -> tuple[bytes, MsgType, int, int, int, bytes]:
    """Parse and strictly validate a v2 frame, hard-rejecting any non-v2 version byte."""
    if len(frame) < HEADER_STRUCT.size:
        raise ProtocolVersionError(
            f"Malformed frame: expected at least {HEADER_STRUCT.size} bytes, got {len(frame)}"
        )
    header = frame[: HEADER_STRUCT.size]
    version, raw_type, flags, epoch, seq = HEADER_STRUCT.unpack(header)
    if version != PROTOCOL_VERSION:
        raise ProtocolVersionError(
            f"Unsupported protocol version 0x{version:02x}; only v2 (0x{PROTOCOL_VERSION:02x}) is accepted"
        )
    try:
        msg_type = MsgType(raw_type)
    except ValueError as exc:
        raise ValueError(f"Unknown v2 message type 0x{raw_type:02x}") from exc
    return header, msg_type, flags, epoch, seq, frame[HEADER_STRUCT.size :]


def load_or_create_identity_key(key_path: str | Path) -> mldsa.MLDSA65PrivateKey:
    """Load an ML-DSA-65 private seed from disk, or generate and persist one (0600)."""
    path = Path(key_path)
    if path.exists():
        raw = path.read_bytes()
        if len(raw) == MLDSA65_PRIV_SEED_LEN:
            return mldsa.MLDSA65PrivateKey.from_seed_bytes(raw)
        loaded = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(loaded, mldsa.MLDSA65PrivateKey):
            raise TypeError(f"Key file {path} does not contain an ML-DSA-65 private key")
        return loaded

    path.parent.mkdir(parents=True, exist_ok=True)
    key = mldsa.MLDSA65PrivateKey.generate()
    seed = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, seed)
    finally:
        os.close(fd)
    return key


def public_key_raw_bytes(pub_key: mldsa.MLDSA65PublicKey) -> bytes:
    """Serialize an ML-DSA-65 public key to raw bytes."""
    return pub_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def compute_safety_number(local_pub_bytes: bytes, peer_pub_bytes: bytes) -> str:
    """Compute a symmetric 60-digit peer safety number from both ML-DSA-65 public keys."""
    first, second = sorted((local_pub_bytes, peer_pub_bytes))
    digest = hashlib.sha512(b"armadillo-v2-safety-number|" + first + second).digest()
    groups = []
    for idx in range(12):
        chunk = digest[idx * 5 : (idx + 1) * 5]
        groups.append(f"{int.from_bytes(chunk, 'big') % 100000:05d}")
    return " ".join(groups)


def _select_padding_bucket(total_len: int) -> int:
    """Return the fixed bucket size >= total_len (or next 64 KiB multiple above 65536)."""
    for bucket in PADDING_BUCKETS:
        if total_len <= bucket:
            return bucket
    return ((total_len + LARGE_BUCKET_STEP - 1) // LARGE_BUCKET_STEP) * LARGE_BUCKET_STEP


def pad_payload(plaintext: bytes) -> bytes:
    """Wrap plaintext in [4B length][plaintext][random padding] aligned to fixed buckets."""
    total_needed = U32_STRUCT.size + len(plaintext)
    bucket_size = _select_padding_bucket(total_needed)
    pad_len = bucket_size - total_needed
    return U32_STRUCT.pack(len(plaintext)) + plaintext + os.urandom(pad_len)


def unpad_payload(padded: bytes) -> bytes:
    """Validate and extract plaintext from a fixed-bucket padded inner envelope."""
    if len(padded) < U32_STRUCT.size:
        raise PaddingError(
            f"Malformed inner envelope: expected at least {U32_STRUCT.size} bytes, got {len(padded)}"
        )
    (plaintext_len,) = U32_STRUCT.unpack(padded[: U32_STRUCT.size])
    available = len(padded) - U32_STRUCT.size
    if plaintext_len > available:
        raise PaddingError(
            f"Malformed inner envelope: declared length {plaintext_len} exceeds payload capacity {available}"
        )
    return padded[U32_STRUCT.size : U32_STRUCT.size + plaintext_len]


def parse_send_jitter(
    value: tuple[int, int] | list[int] | int | str | None,
) -> tuple[int, int] | None:
    """Parse optional send jitter configuration into (min_ms, max_ms) or None when disabled."""
    if value is None:
        return None
    if isinstance(value, str):
        raw = value.strip()
        if not raw or raw == "0":
            return None
        sep = "," if "," in raw else ("-" if "-" in raw else None)
        if sep is not None:
            parts = [part.strip() for part in raw.split(sep)]
            if len(parts) != 2:
                raise ValueError(f"Invalid SEND_JITTER_MS format: {value!r}")
            min_ms, max_ms = int(parts[0]), int(parts[1])
        else:
            min_ms, max_ms = 0, int(raw)
    elif isinstance(value, int):
        min_ms, max_ms = 0, value
    elif isinstance(value, (tuple, list)) and len(value) == 2:
        min_ms, max_ms = int(value[0]), int(value[1])
    else:
        raise ValueError(f"Invalid send_jitter_ms value: {value!r}")

    if min_ms < 0 or max_ms < 0 or min_ms > max_ms:
        raise ValueError(f"Invalid send jitter bounds: ({min_ms}, {max_ms})")
    if min_ms == 0 and max_ms == 0:
        return None
    return (min_ms, max_ms)


def _derive_message_step(
    chain_key: bytes,
    direction: bytes,
    epoch: int,
    seq: int,
) -> tuple[bytes, bytes, bytes]:
    """Advance symmetric chain key and deterministically derive (next_ck, msg_key, nonce)."""
    salt = struct.pack(">IQ", epoch, seq)
    info = b"armadillo-v2-msg|" + direction + b"|" + salt
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=32 + 32 + AES_GCM_NONCE_LEN,
        salt=salt,
        info=info,
    ).derive(chain_key)
    return okm[:32], okm[32:64], okm[64:76]


def _derive_control_key_and_nonce(
    root_key: bytes,
    session_id: bytes,
    label: bytes,
    target_epoch: int,
) -> tuple[bytes, bytes]:
    """Derive a one-time AEAD key and deterministic 12B nonce for rekey control frames."""
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=32 + AES_GCM_NONCE_LEN,
        salt=session_id,
        info=b"armadillo-v2-ctrl|" + label + b"|" + struct.pack(">I", target_epoch),
    ).derive(root_key)
    return okm[:32], okm[32:44]


def _derive_epoch_chains(
    root_key: bytes,
    salt: bytes,
    epoch: int,
) -> tuple[bytes, bytes]:
    """Derive directional Alice->Bob and Bob->Alice chain keys for an epoch."""
    epoch_bytes = struct.pack(">I", epoch)
    a2b = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"armadillo-v2-chain-a2b|" + epoch_bytes,
    ).derive(root_key)
    b2a = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"armadillo-v2-chain-b2a|" + epoch_bytes,
    ).derive(root_key)
    return a2b, b2a


def _coerce_peer_public_bytes(
    peer_key: bytes | mldsa.MLDSA65PublicKey | None,
) -> bytes | None:
    if peer_key is None:
        return None
    if isinstance(peer_key, mldsa.MLDSA65PublicKey):
        return public_key_raw_bytes(peer_key)
    return bytes(peer_key)


class SecureClient:
    def __init__(
        self,
        message_queue,
        activity_queue=None,
        inbound_role="assistant",
        responder=None,
        break_on_tamper=False,
        identity_private_key: mldsa.MLDSA65PrivateKey | None = None,
        identity_key_path: str | Path | None = None,
        peer_identity_public_key: bytes | mldsa.MLDSA65PublicKey | None = None,
        peer_verifier: Callable[[bytes, str], bool] | None = None,
        rekey_interval: int = DEFAULT_REKEY_INTERVAL,
        send_jitter_ms: tuple[int, int] | int | str | None = None,
    ):
        self.message_queue = message_queue
        self.activity_queue = activity_queue if activity_queue is not None else []
        self.inbound_role = inbound_role
        self.responder = responder
        self.break_on_tamper = break_on_tamper
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        if identity_private_key is not None:
            self.identity_private_key = identity_private_key
        elif identity_key_path is not None:
            self.identity_private_key = load_or_create_identity_key(identity_key_path)
        else:
            self.identity_private_key = mldsa.MLDSA65PrivateKey.generate()

        self.identity_public_key = self.identity_private_key.public_key()
        self.identity_public_bytes = public_key_raw_bytes(self.identity_public_key)
        self.expected_peer_public_bytes = _coerce_peer_public_bytes(peer_identity_public_key)
        self.peer_verifier = peer_verifier
        self.rekey_interval = rekey_interval
        jitter_source = (
            os.environ.get("SEND_JITTER_MS") if send_jitter_ms is None else send_jitter_ms
        )
        self.send_jitter_ms = parse_send_jitter(jitter_source)

        self.is_initiator = False
        self.peer_identity_public_key: mldsa.MLDSA65PublicKey | None = None
        self.peer_identity_public_bytes: bytes | None = None
        self.safety_number: str | None = None
        self.session_id: bytes | None = None
        self.aes_key: bytes | None = None  # Public session fingerprint (not a raw encryption key)

        self.root_key: bytes | None = None
        self.send_epoch = 0
        self.recv_epoch = 0
        self.send_seq = 0
        self.send_chain_key: bytes | None = None
        self._recv_chains: dict[int, tuple[bytes, int]] = {}

        self._send_lock = threading.RLock()
        self._pending_rekey: tuple[int, mlkem.MLKEM768PrivateKey, bytes] | None = None
        self._rekey_event = threading.Event()
        self._closed = False
        self._outbound_queue: queue.Queue[bytes | None] | None = None
        self._outbound_worker: threading.Thread | None = None
        self._stop_outbound_event = threading.Event()

    def _record_activity(self, title, detail, direction, kind="status", data=None):
        event = {
            "title": title,
            "detail": detail,
            "direction": direction,
            "kind": kind,
        }
        if data is not None:
            event["data"] = data
        self.activity_queue.append(event)

    def close(self):
        """Cleanly close the client connection and stop any outbound jitter worker."""
        self._closed = True
        self._rekey_event.set()
        self._stop_outbound_event.set()
        worker = self._outbound_worker
        outbound_q = self._outbound_queue
        if outbound_q is not None:
            outbound_q.put(None)
        if worker is not None and worker.is_alive() and worker is not threading.current_thread():
            worker.join(timeout=2.0)
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        finally:
            self.conn.close()

    def _recv_exact(self, num_bytes: int) -> bytes:
        """Read exactly num_bytes from the TCP socket stream."""
        buf = bytearray()
        while len(buf) < num_bytes:
            chunk = self.conn.recv(num_bytes - len(buf))
            if not chunk:
                raise ConnectionError("Connection closed before payload was fully received")
            buf.extend(chunk)
        return bytes(buf)

    def _ensure_outbound_worker_locked(self) -> queue.Queue[bytes | None]:
        if self._outbound_queue is None:
            self._outbound_queue = queue.Queue()
        if self._outbound_worker is None:
            self._outbound_worker = threading.Thread(
                target=self._outbound_worker_loop,
                daemon=True,
                name="armadillo-outbound-jitter",
            )
            self._outbound_worker.start()
        return self._outbound_queue

    def _outbound_worker_loop(self) -> None:
        assert self._outbound_queue is not None
        while True:
            framed = self._outbound_queue.get()
            try:
                if framed is None or self._closed:
                    break
                if self.send_jitter_ms is not None:
                    min_ms, max_ms = self.send_jitter_ms
                    span = max_ms - min_ms
                    delay_ms = min_ms + (secrets.randbelow(span + 1) if span > 0 else 0)
                    if delay_ms > 0 and self._stop_outbound_event.wait(timeout=delay_ms / 1000.0):
                        break
                if self._closed:
                    break
                try:
                    self.conn.sendall(framed)
                except OSError:
                    break
            finally:
                self._outbound_queue.task_done()

    def _send_frame(self, frame: bytes) -> None:
        framed = U32_STRUCT.pack(len(frame)) + frame
        self.conn.sendall(framed)

    def _enqueue_or_send_locked(self, frame: bytes) -> None:
        if self.send_jitter_ms is None:
            self._send_frame(frame)
            return
        framed = U32_STRUCT.pack(len(frame)) + frame
        outbound_q = self._ensure_outbound_worker_locked()
        outbound_q.put(framed)

    def _recv_frame(self) -> tuple[bytes, MsgType, int, int, int, bytes]:
        raw_len = self._recv_exact(4)
        (length,) = U32_STRUCT.unpack(raw_len)
        if length < MIN_PACKET_SIZE or length > MAX_PACKET_SIZE:
            raise ValueError(f"Packet length {length} outside allowed bounds [{MIN_PACKET_SIZE}, {MAX_PACKET_SIZE}]")
        frame = self._recv_exact(length)
        return unpack_v2_frame(frame)

    def connect(self, port=5000, role="Alice (Initiator)", host="127.0.0.1", max_retries=None, retry_delay=1.0):
        attempts = 0
        while True:
            try:
                self.conn.connect((host, port))
                break
            except ConnectionRefusedError:
                attempts += 1
                if max_retries is not None and attempts >= max_retries:
                    raise ConnectionRefusedError(
                        f"Could not connect to {host}:{port} after {attempts} attempts"
                    ) from None
                print(f"[{role}] Server offline. Retrying in {retry_delay} seconds...")
                time.sleep(retry_delay)

        self.message_queue.append({"role": "system", "content": "🟢 Connected to Zero-Knowledge Server."})

        self._perform_handshake(role)
        threading.Thread(target=self._receive_loop, daemon=True).start()

    def _verify_and_pin_peer(self, peer_pub_bytes: bytes) -> mldsa.MLDSA65PublicKey:
        if len(peer_pub_bytes) != MLDSA65_PUB_LEN:
            raise AuthenticationError("Invalid ML-DSA-65 peer public key length")

        peer_pub = mldsa.MLDSA65PublicKey.from_public_bytes(peer_pub_bytes)
        if self.expected_peer_public_bytes is not None and not hmac.compare_digest(
            peer_pub_bytes, self.expected_peer_public_bytes
        ):
            raise AuthenticationError("Peer ML-DSA-65 identity key does not match pinned key")

        safety_number = compute_safety_number(self.identity_public_bytes, peer_pub_bytes)
        if self.peer_verifier is not None and not self.peer_verifier(peer_pub_bytes, safety_number):
            raise AuthenticationError("Peer safety number verification rejected")

        self.peer_identity_public_key = peer_pub
        self.peer_identity_public_bytes = peer_pub_bytes
        self.safety_number = safety_number
        return peer_pub

    def _perform_handshake(self, role: str) -> None:
        self.is_initiator = role == "Alice (Initiator)"
        self.message_queue.append(
            {"role": "system", "content": f"🔄 Initiating v2 Authenticated Hybrid Handshake as {role}..."}
        )

        if self.is_initiator:
            alice_x25519_priv = x25519.X25519PrivateKey.generate()
            alice_x25519_pub = alice_x25519_priv.public_key().public_bytes_raw()
            alice_mlkem_priv = mlkem.MLKEM768PrivateKey.generate()
            alice_mlkem_pub = alice_mlkem_priv.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            alice_nonce = os.urandom(HANDSHAKE_NONCE_LEN)

            alice_body = (
                alice_nonce
                + alice_x25519_pub
                + alice_mlkem_pub
                + self.identity_public_bytes
            )
            alice_header = HEADER_STRUCT.pack(PROTOCOL_VERSION, int(MsgType.HELLO_INIT), 0, 0, 0)
            alice_sig = self.identity_private_key.sign(
                b"armadillo-v2-hello-init|" + alice_header + alice_body
            )
            hello_init_frame = (
                alice_header + alice_body + U16_STRUCT.pack(len(alice_sig)) + alice_sig
            )
            self._send_frame(hello_init_frame)

            bob_header, msg_type, _, epoch, seq, bob_payload = self._recv_frame()
            if msg_type != MsgType.HELLO_RESP or epoch != 0 or seq != 0:
                raise AuthenticationError("Unexpected handshake response frame")

            body_len = HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + MLKEM768_CT_LEN + MLDSA65_PUB_LEN
            if len(bob_payload) < body_len + 2:
                raise AuthenticationError("Truncated HELLO_RESP payload")

            bob_body = bob_payload[:body_len]
            (sig_len,) = U16_STRUCT.unpack(bob_payload[body_len : body_len + 2])
            bob_sig = bob_payload[body_len + 2 :]
            if len(bob_sig) != sig_len:
                raise AuthenticationError("Malformed HELLO_RESP signature length")

            offset = HANDSHAKE_NONCE_LEN
            bob_x25519_pub_bytes = bob_body[offset : offset + X25519_PUB_LEN]
            offset += X25519_PUB_LEN
            mlkem_ciphertext = bob_body[offset : offset + MLKEM768_CT_LEN]
            offset += MLKEM768_CT_LEN
            bob_id_pub_bytes = bob_body[offset : offset + MLDSA65_PUB_LEN]

            bob_id_pub = self._verify_and_pin_peer(bob_id_pub_bytes)
            transcript_hash = hashlib.sha256(
                b"armadillo-v2-transcript|" + hello_init_frame + bob_header + bob_body
            ).digest()
            try:
                bob_id_pub.verify(bob_sig, b"armadillo-v2-hello-resp|" + transcript_hash)
            except Exception as exc:
                raise AuthenticationError("Bob ML-DSA-65 signature verification failed") from exc

            bob_x25519_pub = x25519.X25519PublicKey.from_public_bytes(bob_x25519_pub_bytes)
            classical_secret = alice_x25519_priv.exchange(bob_x25519_pub)
            pq_secret = alice_mlkem_priv.decapsulate(mlkem_ciphertext)
        else:
            alice_header, msg_type, _, epoch, seq, alice_payload = self._recv_frame()
            if msg_type != MsgType.HELLO_INIT or epoch != 0 or seq != 0:
                raise AuthenticationError("Unexpected handshake initiation frame")

            body_len = HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + MLKEM768_PUB_LEN + MLDSA65_PUB_LEN
            if len(alice_payload) < body_len + 2:
                raise AuthenticationError("Truncated HELLO_INIT payload")

            alice_body = alice_payload[:body_len]
            (sig_len,) = U16_STRUCT.unpack(alice_payload[body_len : body_len + 2])
            alice_sig = alice_payload[body_len + 2 :]
            if len(alice_sig) != sig_len:
                raise AuthenticationError("Malformed HELLO_INIT signature length")

            offset = HANDSHAKE_NONCE_LEN
            alice_x25519_pub_bytes = alice_body[offset : offset + X25519_PUB_LEN]
            offset += X25519_PUB_LEN
            alice_mlkem_pub_bytes = alice_body[offset : offset + MLKEM768_PUB_LEN]
            offset += MLKEM768_PUB_LEN
            alice_id_pub_bytes = alice_body[offset : offset + MLDSA65_PUB_LEN]

            alice_id_pub = self._verify_and_pin_peer(alice_id_pub_bytes)
            try:
                alice_id_pub.verify(
                    alice_sig, b"armadillo-v2-hello-init|" + alice_header + alice_body
                )
            except Exception as exc:
                raise AuthenticationError("Alice ML-DSA-65 signature verification failed") from exc

            hello_init_frame = alice_header + alice_payload

            bob_x25519_priv = x25519.X25519PrivateKey.generate()
            bob_x25519_pub = bob_x25519_priv.public_key().public_bytes_raw()
            alice_mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(alice_mlkem_pub_bytes)
            pq_secret, mlkem_ciphertext = alice_mlkem_pub.encapsulate()
            bob_nonce = os.urandom(HANDSHAKE_NONCE_LEN)

            bob_body = (
                bob_nonce
                + bob_x25519_pub
                + mlkem_ciphertext
                + self.identity_public_bytes
            )
            bob_header = HEADER_STRUCT.pack(PROTOCOL_VERSION, int(MsgType.HELLO_RESP), 0, 0, 0)
            transcript_hash = hashlib.sha256(
                b"armadillo-v2-transcript|" + hello_init_frame + bob_header + bob_body
            ).digest()
            bob_sig = self.identity_private_key.sign(b"armadillo-v2-hello-resp|" + transcript_hash)
            hello_resp_frame = bob_header + bob_body + U16_STRUCT.pack(len(bob_sig)) + bob_sig
            self._send_frame(hello_resp_frame)

            alice_x25519_pub = x25519.X25519PublicKey.from_public_bytes(alice_x25519_pub_bytes)
            classical_secret = bob_x25519_priv.exchange(alice_x25519_pub)

        combined_secrets = classical_secret + pq_secret
        self._record_activity(
            "Hybrid key material mixed",
            "X25519 and ML-KEM-768 shared secrets authenticated via ML-DSA-65",
            "local",
            kind="key_mix",
            data={
                "x25519_bytes": len(classical_secret),
                "x25519_fingerprint": hashlib.sha256(classical_secret).hexdigest()[:16],
                "mlkem_bytes": len(pq_secret),
                "mlkem_fingerprint": hashlib.sha256(pq_secret).hexdigest()[:16],
                "combined_bytes": len(combined_secrets),
                "combined_fingerprint": hashlib.sha256(combined_secrets).hexdigest()[:16],
                "safety_number": self.safety_number,
            },
        )

        self.session_id = transcript_hash
        self.root_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=transcript_hash,
            info=b"armadillo-v2-root",
        ).derive(combined_secrets)
        self.aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=transcript_hash,
            info=b"armadillo-v2-session-fingerprint",
        ).derive(self.root_key)

        a2b_chain, b2a_chain = _derive_epoch_chains(self.root_key, transcript_hash, epoch=0)
        self.send_epoch = 0
        self.recv_epoch = 0
        self.send_seq = 0
        if self.is_initiator:
            self.send_chain_key = a2b_chain
            self._recv_chains = {0: (b2a_chain, 0)}
        else:
            self.send_chain_key = b2a_chain
            self._recv_chains = {0: (a2b_chain, 0)}

        self._record_activity(
            "HKDF derived session key",
            "v2 root key, directional ratchet chains, and peer safety number derived locally",
            "local",
            kind="derived_key",
            data={
                "algorithm": "HKDF-SHA256",
                "info": "armadillo-v2-root",
                "key_bytes": len(self.root_key),
                "key_fingerprint": hashlib.sha256(self.aes_key).hexdigest()[:16],
                "safety_number": self.safety_number,
            },
        )

        self.message_queue.append(
            {
                "role": "system",
                "content": f"✅ v2 Authenticated PQ Session Established! Safety Number: {self.safety_number}",
            }
        )

    def _send_rekey_init_locked(self) -> None:
        if not self.is_initiator:
            raise RuntimeError("Only the initiator (Alice) may trigger ML-KEM-768 rekeys")
        if self.root_key is None or self.session_id is None:
            raise RuntimeError("Handshake must complete before rekeying")
        if self._pending_rekey is not None:
            return

        target_epoch = self.send_epoch + 1
        rekey_mlkem_priv = mlkem.MLKEM768PrivateKey.generate()
        rekey_mlkem_pub = rekey_mlkem_priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        sig = self.identity_private_key.sign(
            b"armadillo-v2-rekey-init|"
            + U32_STRUCT.pack(target_epoch)
            + self.session_id
            + rekey_mlkem_pub
        )
        header = HEADER_STRUCT.pack(PROTOCOL_VERSION, int(MsgType.REKEY_KEM_INIT), 0, target_epoch, 0)
        ctrl_key, ctrl_nonce = _derive_control_key_and_nonce(
            self.root_key, self.session_id, b"init", target_epoch
        )
        encrypted = AESGCM(ctrl_key).encrypt(
            ctrl_nonce,
            rekey_mlkem_pub + U16_STRUCT.pack(len(sig)) + sig,
            associated_data=header,
        )
        init_frame = header + encrypted
        self._rekey_event.clear()
        self._pending_rekey = (target_epoch, rekey_mlkem_priv, init_frame)
        self._enqueue_or_send_locked(init_frame)
        self._record_activity(
            "ML-KEM-768 rekey initiated",
            f"Initiated post-quantum ratchet to epoch {target_epoch}",
            "outbound",
            kind="rekey",
            data={"target_epoch": target_epoch},
        )

    def rekey(self, wait: bool = False, timeout: float = 5.0) -> None:
        """Initiate a periodic ML-KEM-768 ratchet step (initiator only)."""
        with self._send_lock:
            self._send_rekey_init_locked()
        if wait and not self._rekey_event.wait(timeout=timeout):
            raise TimeoutError("Timed out waiting for ML-KEM-768 rekey response")

    def _handle_rekey_init(self, header: bytes, target_epoch: int, seq: int, payload: bytes) -> None:
        if self.is_initiator:
            raise AuthenticationError("Responder attempted to initiate rekey")
        if seq != 0 or target_epoch != self.send_epoch + 1:
            raise ReplayError(
                f"Invalid REKEY_KEM_INIT epoch/seq ({target_epoch}/{seq}); expected ({self.send_epoch + 1}/0)"
            )
        if self.root_key is None or self.session_id is None or self.peer_identity_public_key is None:
            raise RuntimeError("Session not initialized")

        ctrl_key, ctrl_nonce = _derive_control_key_and_nonce(
            self.root_key, self.session_id, b"init", target_epoch
        )
        decrypted = AESGCM(ctrl_key).decrypt(ctrl_nonce, payload, associated_data=header)
        if len(decrypted) < MLKEM768_PUB_LEN + 2:
            raise AuthenticationError("Malformed REKEY_KEM_INIT payload")

        rekey_mlkem_pub_bytes = decrypted[:MLKEM768_PUB_LEN]
        (sig_len,) = U16_STRUCT.unpack(decrypted[MLKEM768_PUB_LEN : MLKEM768_PUB_LEN + 2])
        sig = decrypted[MLKEM768_PUB_LEN + 2 :]
        if len(sig) != sig_len:
            raise AuthenticationError("Malformed REKEY_KEM_INIT signature length")

        self.peer_identity_public_key.verify(
            sig,
            b"armadillo-v2-rekey-init|"
            + U32_STRUCT.pack(target_epoch)
            + self.session_id
            + rekey_mlkem_pub_bytes,
        )

        rekey_mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(rekey_mlkem_pub_bytes)
        new_pq_secret, mlkem_ct = rekey_mlkem_pub.encapsulate()

        init_frame = header + payload
        resp_header = HEADER_STRUCT.pack(
            PROTOCOL_VERSION, int(MsgType.REKEY_KEM_RESP), 0, target_epoch, 0
        )
        rekey_transcript = hashlib.sha256(
            b"armadillo-v2-rekey-transcript|" + init_frame + resp_header + mlkem_ct
        ).digest()
        bob_sig = self.identity_private_key.sign(
            b"armadillo-v2-rekey-resp|"
            + U32_STRUCT.pack(target_epoch)
            + self.session_id
            + rekey_transcript
        )
        resp_ctrl_key, resp_ctrl_nonce = _derive_control_key_and_nonce(
            self.root_key, self.session_id, b"resp", target_epoch
        )
        encrypted_resp = AESGCM(resp_ctrl_key).encrypt(
            resp_ctrl_nonce,
            mlkem_ct + U16_STRUCT.pack(len(bob_sig)) + bob_sig,
            associated_data=resp_header,
        )

        new_root_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=rekey_transcript,
            info=b"armadillo-v2-root-ratchet|" + U32_STRUCT.pack(target_epoch),
        ).derive(self.root_key + new_pq_secret)
        new_a2b_chain, new_b2a_chain = _derive_epoch_chains(
            new_root_key, rekey_transcript, epoch=target_epoch
        )

        with self._send_lock:
            self.root_key = new_root_key
            self.send_epoch = target_epoch
            self.send_seq = 0
            self.send_chain_key = new_b2a_chain
            # Retain previous recv chain until Alice sends DATA in target_epoch.
            self._recv_chains[target_epoch] = (new_a2b_chain, 0)
            self._enqueue_or_send_locked(resp_header + encrypted_resp)

        self._record_activity(
            "ML-KEM-768 rekey completed",
            f"Responder ratcheted send_epoch to {target_epoch}",
            "inbound",
            kind="rekey",
            data={"send_epoch": target_epoch},
        )

    def _handle_rekey_resp(self, header: bytes, target_epoch: int, seq: int, payload: bytes) -> None:
        if not self.is_initiator or self._pending_rekey is None:
            raise AuthenticationError("Unexpected REKEY_KEM_RESP frame")
        pending_epoch, rekey_mlkem_priv, init_frame = self._pending_rekey
        if seq != 0 or target_epoch != pending_epoch:
            raise ReplayError(
                f"Invalid REKEY_KEM_RESP epoch/seq ({target_epoch}/{seq}); expected ({pending_epoch}/0)"
            )
        if self.root_key is None or self.session_id is None or self.peer_identity_public_key is None:
            raise RuntimeError("Session not initialized")

        resp_ctrl_key, resp_ctrl_nonce = _derive_control_key_and_nonce(
            self.root_key, self.session_id, b"resp", target_epoch
        )
        decrypted = AESGCM(resp_ctrl_key).decrypt(resp_ctrl_nonce, payload, associated_data=header)
        if len(decrypted) < MLKEM768_CT_LEN + 2:
            raise AuthenticationError("Malformed REKEY_KEM_RESP payload")

        mlkem_ct = decrypted[:MLKEM768_CT_LEN]
        (sig_len,) = U16_STRUCT.unpack(decrypted[MLKEM768_CT_LEN : MLKEM768_CT_LEN + 2])
        bob_sig = decrypted[MLKEM768_CT_LEN + 2 :]
        if len(bob_sig) != sig_len:
            raise AuthenticationError("Malformed REKEY_KEM_RESP signature length")

        rekey_transcript = hashlib.sha256(
            b"armadillo-v2-rekey-transcript|" + init_frame + header + mlkem_ct
        ).digest()
        self.peer_identity_public_key.verify(
            bob_sig,
            b"armadillo-v2-rekey-resp|"
            + U32_STRUCT.pack(target_epoch)
            + self.session_id
            + rekey_transcript,
        )

        new_pq_secret = rekey_mlkem_priv.decapsulate(mlkem_ct)
        new_root_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=rekey_transcript,
            info=b"armadillo-v2-root-ratchet|" + U32_STRUCT.pack(target_epoch),
        ).derive(self.root_key + new_pq_secret)
        new_a2b_chain, new_b2a_chain = _derive_epoch_chains(
            new_root_key, rekey_transcript, epoch=target_epoch
        )

        with self._send_lock:
            self.root_key = new_root_key
            self.send_epoch = target_epoch
            self.send_seq = 0
            self.send_chain_key = new_a2b_chain
            self._pending_rekey = None

        self.recv_epoch = target_epoch
        self._recv_chains = {target_epoch: (new_b2a_chain, 0)}
        self._rekey_event.set()
        self._record_activity(
            "ML-KEM-768 rekey completed",
            f"Initiator ratcheted send_epoch and recv_epoch to {target_epoch}",
            "inbound",
            kind="rekey",
            data={"send_epoch": target_epoch, "recv_epoch": target_epoch},
        )

    def encrypt_and_send(self, plaintext: str):
        raw_plaintext = plaintext.encode("utf-8")
        padded_plaintext = pad_payload(raw_plaintext)
        self._record_activity(
            "Plaintext prepared",
            f"{len(raw_plaintext)} bytes padded to {len(padded_plaintext)}-byte bucket locally",
            "outbound",
            kind="plaintext",
            data={"text": plaintext, "padded_bytes": len(padded_plaintext)},
        )

        with self._send_lock:
            if self.send_chain_key is None:
                raise RuntimeError("Cannot encrypt before v2 handshake completes")

            direction = b"a2b" if self.is_initiator else b"b2a"
            epoch = self.send_epoch
            seq = self.send_seq
            next_chain, msg_key, nonce = _derive_message_step(
                self.send_chain_key, direction, epoch, seq
            )
            header = HEADER_STRUCT.pack(
                PROTOCOL_VERSION, int(MsgType.DATA), FLAG_PADDED, epoch, seq
            )
            ciphertext = AESGCM(msg_key).encrypt(
                nonce, padded_plaintext, associated_data=header
            )
            self.send_chain_key = next_chain
            self.send_seq = seq + 1

            payload_details = {
                "version": PROTOCOL_VERSION,
                "epoch": epoch,
                "seq": seq,
                "padded_bytes": len(padded_plaintext),
                "nonce": nonce.hex(),
                "ciphertext": ciphertext.hex(),
            }
            for message in reversed(self.message_queue):
                if (
                    message.get("content") == plaintext
                    and message.get("role") in {"user", "assistant"}
                    and "crypto" not in message
                ):
                    message["crypto"] = payload_details
                    break

            self._record_activity(
                "AES-256-GCM encrypted",
                f"v2 epoch={epoch} seq={seq} ({len(ciphertext)}B ciphertext, {len(padded_plaintext)}B bucket)",
                "outbound",
                kind="encryption",
                data={
                    "epoch": epoch,
                    "seq": seq,
                    "padded_bytes": len(padded_plaintext),
                    "nonce": nonce.hex(),
                    "ciphertext_preview": ciphertext.hex()[:48],
                    "ciphertext_bytes": len(ciphertext),
                },
            )
            self._enqueue_or_send_locked(header + ciphertext)
            self._record_activity(
                "Encrypted packet forwarded",
                "The router can forward bytes but cannot read this message",
                "outbound",
            )

            if (
                self.is_initiator
                and self.rekey_interval
                and self.send_seq >= self.rekey_interval
                and self._pending_rekey is None
            ):
                self._send_rekey_init_locked()

    def send_message(self, plaintext: str):
        """Compatibility name for sending an encrypted message."""
        self.encrypt_and_send(plaintext)

    def _decrypt_data(self, header: bytes, epoch: int, seq: int, ciphertext: bytes) -> tuple[bytes, bytes]:
        if epoch < self.recv_epoch or epoch not in self._recv_chains:
            raise ReplayError(f"Rejected DATA for retired or unknown epoch {epoch}")
        chain_key, expected_seq = self._recv_chains[epoch]
        if seq != expected_seq:
            raise ReplayError(f"Rejected DATA seq={seq} in epoch={epoch}; expected seq={expected_seq}")

        direction = b"b2a" if self.is_initiator else b"a2b"
        next_chain, msg_key, nonce = _derive_message_step(chain_key, direction, epoch, seq)
        padded_plaintext = AESGCM(msg_key).decrypt(nonce, ciphertext, associated_data=header)
        plaintext = unpad_payload(padded_plaintext)

        # Commit ratchet progression only after AEAD authentication succeeds.
        self._recv_chains[epoch] = (next_chain, expected_seq + 1)
        if epoch > self.recv_epoch:
            self.recv_epoch = epoch
            for stale_epoch in [e for e in self._recv_chains if e < epoch]:
                del self._recv_chains[stale_epoch]
        return plaintext, nonce

    def _receive_loop(self):
        while not self._closed:
            try:
                raw_len = self._recv_exact(4)
                (length,) = U32_STRUCT.unpack(raw_len)
                if length < MIN_PACKET_SIZE or length > MAX_PACKET_SIZE:
                    raise ValueError(f"Packet length {length} outside allowed bounds")
                raw_frame = self._recv_exact(length)
            except (ConnectionError, OSError):
                self.message_queue.append({"role": "system", "content": "ℹ️ Relay connection closed."})
                break
            except Exception as exc:
                self.message_queue.append({"role": "system", "content": f"⚠️ Framing error: {exc}"})
                if self.break_on_tamper:
                    break
                continue

            try:
                header, msg_type, _flags, epoch, seq, payload = unpack_v2_frame(raw_frame)

                if msg_type == MsgType.REKEY_KEM_INIT:
                    self._handle_rekey_init(header, epoch, seq, payload)
                    continue
                if msg_type == MsgType.REKEY_KEM_RESP:
                    self._handle_rekey_resp(header, epoch, seq, payload)
                    continue
                if msg_type != MsgType.DATA:
                    raise ValueError(f"Unexpected frame type {msg_type.name} in active session")

                self._record_activity(
                    "Encrypted packet received",
                    f"{len(raw_frame)} bytes received from the router (epoch={epoch}, seq={seq})",
                    "inbound",
                    data={
                        "epoch": epoch,
                        "seq": seq,
                        "ciphertext": payload[:-16].hex() if len(payload) >= 16 else payload.hex(),
                        "authentication_tag": payload[-16:].hex() if len(payload) >= 16 else "",
                    },
                )
                plaintext, nonce = self._decrypt_data(header, epoch, seq, payload)
                received_text = plaintext.decode("utf-8")
                self._record_activity(
                    "AES-GCM authentication passed",
                    f"{len(plaintext)} plaintext bytes recovered locally",
                    "inbound",
                    kind="decryption",
                    data={
                        "epoch": epoch,
                        "seq": seq,
                        "nonce": nonce.hex(),
                        "text": received_text,
                    },
                )
                self.message_queue.append(
                    {
                        "role": self.inbound_role,
                        "content": received_text,
                        "crypto": {
                            "version": PROTOCOL_VERSION,
                            "epoch": epoch,
                            "seq": seq,
                            "nonce": nonce.hex(),
                            "ciphertext": payload.hex(),
                        },
                    }
                )
                if self.responder is not None:
                    response_text = self.responder(received_text)
                    self.message_queue.append({"role": "assistant", "content": response_text})
                    self._record_activity(
                        "Bob AI composed a response",
                        "The responder ran locally after authenticated decryption",
                        "outbound",
                        kind="ai_response",
                        data={"text": response_text},
                    )
                    self.encrypt_and_send(response_text)
            except Exception as exc:
                self.message_queue.append(
                    {"role": "system", "content": f"⚠️ Decryption failed (Tamper detected): {exc}"}
                )
                self._record_activity(
                    "Decryption failed (Tamper detected)",
                    f"Frame verification failed: {exc}",
                    "inbound",
                    kind="tamper_alert",
                    data={"packet_length": len(raw_frame)},
                )
                if self.break_on_tamper:
                    break

"""Active Man-in-the-Middle (MITM) attack simulations against v2 handshake."""

from __future__ import annotations

import socket
import struct
import threading
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from crypto_client import (
    HANDSHAKE_NONCE_LEN,
    HEADER_STRUCT,
    MLDSA65_PUB_LEN,
    MLKEM768_PUB_LEN,
    PROTOCOL_VERSION,
    U16_STRUCT,
    U32_STRUCT,
    X25519_PUB_LEN,
    AuthenticationError,
    MsgType,
    SecureClient,
    public_key_raw_bytes,
)


def _recv_framed(sock: socket.socket) -> bytes:
    raw_len = b""
    while len(raw_len) < 4:
        chunk = sock.recv(4 - len(raw_len))
        if not chunk:
            raise ConnectionError("EOF")
        raw_len += chunk
    (length,) = U32_STRUCT.unpack(raw_len)
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def _send_framed(sock: socket.socket, frame: bytes) -> None:
    sock.sendall(U32_STRUCT.pack(len(frame)) + frame)


class TestMitmAttackSim(unittest.TestCase):
    """Simulate active relay MITM attacks on ephemeral keys and ML-DSA-65 identities."""

    def _start_mitm_pair_proxy(self, transform_a2b, transform_b2a):
        """Start a rogue MITM proxy that accepts Bob then Alice and transforms frames."""
        stop_event = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.5)
        port = srv.getsockname()[1]

        def proxy_loop():
            conns: list[socket.socket] = []
            try:
                while len(conns) < 2 and not stop_event.is_set():
                    try:
                        c, _ = srv.accept()
                        c.settimeout(2.0)
                        conns.append(c)
                    except TimeoutError:
                        continue
                if len(conns) < 2:
                    return
                alice_sock, bob_sock = conns[0], conns[1]

                def forward(src, dst, transformer):
                    while not stop_event.is_set():
                        try:
                            frame = _recv_framed(src)
                        except (ConnectionError, OSError, TimeoutError):
                            break
                        mutated = transformer(frame) if transformer else frame
                        if mutated is not None:
                            try:
                                _send_framed(dst, mutated)
                            except OSError:
                                break

                t1 = threading.Thread(target=forward, args=(alice_sock, bob_sock, transform_a2b), daemon=True)
                t2 = threading.Thread(target=forward, args=(bob_sock, alice_sock, transform_b2a), daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=3)
                t2.join(timeout=3)
            finally:
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                srv.close()

        thread = threading.Thread(target=proxy_loop, daemon=True)
        thread.start()
        return port, stop_event

    def test_mitm_ephemeral_key_tamper_rejected_by_mldsa65(self):
        """Rogue relay swapping Alice's X25519 key without valid signature is rejected by Bob."""
        eve_x25519_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()

        def tamper_alice_ephemeral(frame: bytes) -> bytes:
            if frame[1] != int(MsgType.HELLO_INIT):
                return frame
            header_len = HEADER_STRUCT.size
            nonce_end = header_len + HANDSHAKE_NONCE_LEN
            # Replace Alice's 32B X25519 ephemeral key without Alice's ML-DSA-65 private key
            return frame[:nonce_end] + eve_x25519_pub + frame[nonce_end + X25519_PUB_LEN :]

        port, stop_event = self._start_mitm_pair_proxy(tamper_alice_ephemeral, None)
        alice_key = mldsa.MLDSA65PrivateKey.generate()
        bob_key = mldsa.MLDSA65PrivateKey.generate()

        alice = SecureClient(
            [], identity_private_key=alice_key, peer_identity_public_key=bob_key.public_key()
        )
        bob = SecureClient(
            [], identity_private_key=bob_key, peer_identity_public_key=alice_key.public_key()
        )

        errors: list[Exception] = []

        def run_client(client, role):
            try:
                client.connect(port=port, role=role, max_retries=3)
            except Exception as exc:
                errors.append(exc)

        t_a = threading.Thread(target=run_client, args=(alice, "Alice (Initiator)"), daemon=True)
        t_b = threading.Thread(target=run_client, args=(bob, "Bob (Responder)"), daemon=True)
        t_a.start()
        time.sleep(0.05)
        t_b.start()
        t_a.join(timeout=4)
        t_b.join(timeout=4)

        self.assertTrue(any(isinstance(e, AuthenticationError) for e in errors))
        stop_event.set()
        alice.close()
        bob.close()

    def test_mitm_forged_identity_key_rejected_when_pinned(self):
        """Rogue relay substituting its own ML-DSA-65 identity key + valid sig fails pinning."""
        eve_id = mldsa.MLDSA65PrivateKey.generate()
        eve_id_pub = public_key_raw_bytes(eve_id.public_key())

        def swap_alice_identity(frame: bytes) -> bytes:
            if frame[1] != int(MsgType.HELLO_INIT):
                return frame
            header = frame[: HEADER_STRUCT.size]
            body_len = HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + MLKEM768_PUB_LEN + MLDSA65_PUB_LEN
            body = frame[HEADER_STRUCT.size : HEADER_STRUCT.size + body_len]
            # Replace Alice's identity pubkey with Eve's and re-sign as Eve
            forged_body = body[:-MLDSA65_PUB_LEN] + eve_id_pub
            forged_sig = eve_id.sign(b"armadillo-v2-hello-init|" + header + forged_body)
            return header + forged_body + U16_STRUCT.pack(len(forged_sig)) + forged_sig

        port, stop_event = self._start_mitm_pair_proxy(swap_alice_identity, None)
        alice_key = mldsa.MLDSA65PrivateKey.generate()
        bob_key = mldsa.MLDSA65PrivateKey.generate()

        alice = SecureClient(
            [], identity_private_key=alice_key, peer_identity_public_key=bob_key.public_key()
        )
        bob = SecureClient(
            [], identity_private_key=bob_key, peer_identity_public_key=alice_key.public_key()
        )

        bob_errors: list[Exception] = []
        alice_errors: list[Exception] = []

        def run_alice():
            try:
                alice.connect(port=port, role="Alice (Initiator)", max_retries=3)
            except Exception as exc:
                alice_errors.append(exc)

        def run_bob():
            try:
                bob.connect(port=port, role="Bob (Responder)", max_retries=3)
            except Exception as exc:
                bob_errors.append(exc)

        t_a = threading.Thread(target=run_alice, daemon=True)
        t_b = threading.Thread(target=run_bob, daemon=True)
        t_a.start()
        time.sleep(0.05)
        t_b.start()
        t_b.join(timeout=4)

        self.assertTrue(any(isinstance(e, AuthenticationError) for e in bob_errors))
        self.assertIn("pinned key", str(bob_errors[0]))
        stop_event.set()
        alice.close()
        bob.close()
        t_a.join(timeout=2)

    def test_unpinned_mitm_causes_safety_number_divergence(self):
        """Full active MITM on unpinned TOFU sessions completes both sides with divergent safety numbers."""
        import hashlib

        eve_for_bob = mldsa.MLDSA65PrivateKey.generate()
        eve_for_alice = mldsa.MLDSA65PrivateKey.generate()
        eve_for_bob_pub = public_key_raw_bytes(eve_for_bob.public_key())
        eve_for_alice_pub = public_key_raw_bytes(eve_for_alice.public_key())

        alice_hello_holder: list[bytes] = []

        def mitm_a2b(frame: bytes) -> bytes:
            if frame[1] != int(MsgType.HELLO_INIT):
                return frame
            alice_hello_holder.append(frame)
            header = frame[: HEADER_STRUCT.size]
            body_len = (
                HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + MLKEM768_PUB_LEN + MLDSA65_PUB_LEN
            )
            body = frame[HEADER_STRUCT.size : HEADER_STRUCT.size + body_len]
            eve_mlkem_pub = (
                mlkem.MLKEM768PrivateKey.generate()
                .public_key()
                .public_bytes(Encoding.Raw, PublicFormat.Raw)
            )
            eve_x25519_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
            forged_body = body[:HANDSHAKE_NONCE_LEN] + eve_x25519_pub + eve_mlkem_pub + eve_for_bob_pub
            forged_sig = eve_for_bob.sign(b"armadillo-v2-hello-init|" + header + forged_body)
            return header + forged_body + struct.pack(">H", len(forged_sig)) + forged_sig

        def mitm_b2a(frame: bytes) -> bytes:
            if frame[1] != int(MsgType.HELLO_RESP):
                return frame
            header = frame[: HEADER_STRUCT.size]
            alice_init = alice_hello_holder[0]
            alice_body_start = HEADER_STRUCT.size + HANDSHAKE_NONCE_LEN + X25519_PUB_LEN
            alice_mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(
                alice_init[alice_body_start : alice_body_start + MLKEM768_PUB_LEN]
            )
            _, eve_ct = alice_mlkem_pub.encapsulate()
            eve_x25519_pub = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
            eve_nonce = frame[HEADER_STRUCT.size : HEADER_STRUCT.size + HANDSHAKE_NONCE_LEN]
            forged_body = eve_nonce + eve_x25519_pub + eve_ct + eve_for_alice_pub
            transcript_hash = hashlib.sha256(
                b"armadillo-v2-transcript|" + alice_init + header + forged_body
            ).digest()
            forged_sig = eve_for_alice.sign(b"armadillo-v2-hello-resp|" + transcript_hash)
            return header + forged_body + struct.pack(">H", len(forged_sig)) + forged_sig

        port, stop_event = self._start_mitm_pair_proxy(mitm_a2b, mitm_b2a)
        alice = SecureClient([])
        bob = SecureClient([])
        errors: list[Exception] = []

        def run_alice():
            try:
                alice.connect(port=port, role="Alice (Initiator)", max_retries=3)
            except Exception as exc:
                errors.append(exc)

        def run_bob():
            try:
                bob.connect(port=port, role="Bob (Responder)", max_retries=3)
            except Exception as exc:
                errors.append(exc)

        t_a = threading.Thread(target=run_alice, daemon=True)
        t_b = threading.Thread(target=run_bob, daemon=True)
        t_a.start()
        time.sleep(0.05)
        t_b.start()
        t_a.join(timeout=4)
        t_b.join(timeout=4)

        self.assertEqual(errors, [])
        self.assertIsNotNone(alice.safety_number)
        self.assertIsNotNone(bob.safety_number)
        self.assertNotEqual(alice.safety_number, bob.safety_number)
        self.assertEqual(PROTOCOL_VERSION, 0x02)

        stop_event.set()
        alice.close()
        bob.close()


if __name__ == "__main__":
    unittest.main()

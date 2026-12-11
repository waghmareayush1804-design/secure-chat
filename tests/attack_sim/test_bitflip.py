"""Bit-flipping integrity attack simulations across v2 headers, ciphertexts, tags, and sigs."""

from __future__ import annotations

import socket
import threading
import time
import unittest

from crypto_client import (
    HEADER_STRUCT,
    U32_STRUCT,
    AuthenticationError,
    MsgType,
    SecureClient,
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


class TestBitFlipAttackSim(unittest.TestCase):
    """Simulate bit-flips across every authenticated component of v2 wire frames."""

    def test_bitflip_copies_preserve_session_while_mldsa_sig_bitflip_aborts_handshake(self):
        """Bit-flipped copies of header/ciphertext/tag/seq fail, valid next msg succeeds, and ML-DSA sig flip aborts."""
        stop_event = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.5)
        port = srv.getsockname()[1]

        def proxy():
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

                def a2b():
                    while not stop_event.is_set():
                        try:
                            frame = _recv_framed(conns[0])
                        except (ConnectionError, OSError, TimeoutError):
                            break
                        if frame[1] == int(MsgType.DATA):
                            # Inject 4 corrupted variants BEFORE delivering the authentic frame
                            for mutator in (
                                lambda b: b.__setitem__(2, b[2] ^ 0x80),  # header flags (AAD)
                                lambda b: b.__setitem__(HEADER_STRUCT.size - 1, b[HEADER_STRUCT.size - 1] ^ 0x01),  # seq
                                lambda b: b.__setitem__(HEADER_STRUCT.size + 12, b[HEADER_STRUCT.size + 12] ^ 0x01),  # ciphertext
                                lambda b: b.__setitem__(len(b) - 1, b[-1] ^ 0x01),  # GCM tag
                            ):
                                corrupted = bytearray(frame)
                                mutator(corrupted)
                                _send_framed(conns[1], bytes(corrupted))
                        _send_framed(conns[1], frame)

                def b2a():
                    while not stop_event.is_set():
                        try:
                            frame = _recv_framed(conns[1])
                        except (ConnectionError, OSError, TimeoutError):
                            break
                        _send_framed(conns[0], frame)

                t1 = threading.Thread(target=a2b, daemon=True)
                t2 = threading.Thread(target=b2a, daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=4)
                t2.join(timeout=4)
            finally:
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                srv.close()

        threading.Thread(target=proxy, daemon=True).start()

        alice_queue, bob_queue, bob_activity = [], [], []
        alice = SecureClient(alice_queue, rekey_interval=0)
        bob = SecureClient(bob_queue, activity_queue=bob_activity, inbound_role="user")

        t_a = threading.Thread(
            target=alice.connect,
            kwargs={"port": port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_b = threading.Thread(
            target=bob.connect,
            kwargs={"port": port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_a.start()
        time.sleep(0.05)
        t_b.start()
        t_a.join(timeout=4)
        t_b.join(timeout=4)

        alice.send_message("first authentic")
        alice.send_message("second authentic")
        time.sleep(0.35)

        received = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(received, ["first authentic", "second authentic"])
        tamper_alerts = [e for e in bob_activity if e.get("kind") == "tamper_alert"]
        # 4 bit-flip injections per message -> 8 tamper alerts total
        self.assertEqual(len(tamper_alerts), 8)

        alice.close()
        bob.close()
        stop_event.set()

        # Verify ML-DSA-65 signature bit-flip during HELLO_INIT aborts handshake
        stop2 = threading.Event()
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv2.bind(("127.0.0.1", 0))
        srv2.listen(4)
        srv2.settimeout(0.5)
        port2 = srv2.getsockname()[1]

        def flip_sig_proxy():
            conns = []
            try:
                while len(conns) < 2 and not stop2.is_set():
                    try:
                        c, _ = srv2.accept()
                        c.settimeout(2.0)
                        conns.append(c)
                    except TimeoutError:
                        continue
                if len(conns) == 2:
                    init_frame = bytearray(_recv_framed(conns[0]))
                    init_frame[-10] ^= 0x01  # Flip bit in ML-DSA-65 signature
                    _send_framed(conns[1], bytes(init_frame))
            finally:
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                srv2.close()

        threading.Thread(target=flip_sig_proxy, daemon=True).start()
        a2 = SecureClient([])
        b2 = SecureClient([])
        bob_errors: list[Exception] = []
        alice_errors: list[Exception] = []

        def run_a2():
            try:
                a2.connect(port=port2, role="Alice (Initiator)", max_retries=3)
            except Exception as exc:
                alice_errors.append(exc)

        def run_b2():
            try:
                b2.connect(port=port2, role="Bob (Responder)", max_retries=3)
            except Exception as exc:
                bob_errors.append(exc)

        ta = threading.Thread(target=run_a2, daemon=True)
        tb = threading.Thread(target=run_b2, daemon=True)
        ta.start()
        time.sleep(0.05)
        tb.start()
        tb.join(timeout=4)

        self.assertTrue(any(isinstance(e, AuthenticationError) for e in bob_errors))
        stop2.set()
        a2.close()
        b2.close()
        ta.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

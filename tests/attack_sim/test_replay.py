"""Replay attack simulations against v2 DATA and ML-KEM-768 REKEY frames."""

from __future__ import annotations

import socket
import threading
import time
import unittest

from crypto_client import U32_STRUCT, MsgType, SecureClient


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


class TestReplayAttackSim(unittest.TestCase):
    """Capture and replay DATA and REKEY frames through an adversarial relay."""

    def test_replay_data_and_rekey_frames_rejected(self):
        """Replayed DATA and REKEY_KEM_INIT/RESP frames must be dropped without breaking session."""
        stop_event = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.5)
        port = srv.getsockname()[1]

        captured_a2b: list[bytes] = []
        captured_b2a: list[bytes] = []
        sockets: dict[str, socket.socket] = {}
        ready = threading.Event()

        def relay_loop():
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
                sockets["alice"] = conns[0]
                sockets["bob"] = conns[1]
                ready.set()

                def pump(src, dst, sink):
                    while not stop_event.is_set():
                        try:
                            frame = _recv_framed(src)
                        except (ConnectionError, OSError, TimeoutError):
                            break
                        sink.append(frame)
                        try:
                            _send_framed(dst, frame)
                        except OSError:
                            break

                t1 = threading.Thread(
                    target=pump, args=(conns[0], conns[1], captured_a2b), daemon=True
                )
                t2 = threading.Thread(
                    target=pump, args=(conns[1], conns[0], captured_b2a), daemon=True
                )
                t1.start()
                t2.start()
                t1.join(timeout=5)
                t2.join(timeout=5)
            finally:
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                srv.close()

        threading.Thread(target=relay_loop, daemon=True).start()

        alice_queue, bob_queue = [], []
        alice_activity, bob_activity = [], []
        alice = SecureClient(alice_queue, activity_queue=alice_activity, rekey_interval=0)
        bob = SecureClient(
            bob_queue, activity_queue=bob_activity, inbound_role="user"
        )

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
        ready.wait(timeout=2)

        # 1. Send valid DATA message and capture it
        alice.send_message("authorize transfer 100")
        time.sleep(0.2)
        data_frames = [f for f in captured_a2b if f[1] == int(MsgType.DATA)]
        self.assertEqual(len(data_frames), 1)

        # Replay captured DATA frame twice to Bob
        _send_framed(sockets["bob"], data_frames[0])
        _send_framed(sockets["bob"], data_frames[0])
        time.sleep(0.2)

        bob_msgs = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(bob_msgs, ["authorize transfer 100"])
        self.assertGreaterEqual(
            len([e for e in bob_activity if e.get("kind") == "tamper_alert"]), 2
        )

        # 2. Trigger valid ML-KEM-768 rekey (epoch 0 -> 1) and capture both control frames
        alice.rekey(wait=True, timeout=3.0)
        time.sleep(0.1)
        rekey_inits = [f for f in captured_a2b if f[1] == int(MsgType.REKEY_KEM_INIT)]
        rekey_resps = [f for f in captured_b2a if f[1] == int(MsgType.REKEY_KEM_RESP)]
        self.assertEqual(len(rekey_inits), 1)
        self.assertEqual(len(rekey_resps), 1)

        # Replay REKEY_KEM_INIT to Bob and REKEY_KEM_RESP to Alice
        prev_bob_alerts = len([e for e in bob_activity if e.get("kind") == "tamper_alert"])
        prev_alice_alerts = len([e for e in alice_activity if e.get("kind") == "tamper_alert"])
        _send_framed(sockets["bob"], rekey_inits[0])
        _send_framed(sockets["alice"], rekey_resps[0])
        time.sleep(0.25)

        self.assertGreater(
            len([e for e in bob_activity if e.get("kind") == "tamper_alert"]),
            prev_bob_alerts,
        )
        self.assertGreater(
            len([e for e in alice_activity if e.get("kind") == "tamper_alert"]),
            prev_alice_alerts,
        )

        # 3. Verify legitimate traffic in epoch=1 still succeeds after replay attacks
        alice.send_message("post-replay-epoch-1")
        time.sleep(0.25)
        bob_msgs = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(bob_msgs, ["authorize transfer 100", "post-replay-epoch-1"])
        self.assertEqual(bob.recv_epoch, 1)

        stop_event.set()
        alice.close()
        bob.close()


if __name__ == "__main__":
    unittest.main()

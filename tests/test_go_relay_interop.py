"""Python v2 SecureClient <-> Go blind TCP relay interoperability test."""

from __future__ import annotations

import shutil
import signal
import socket
import subprocess
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa

from crypto_client import SecureClient

REPO_ROOT = Path(__file__).resolve().parent.parent
RELAY_GO_DIR = REPO_ROOT / "relay-go"
RELAY_BINARY = RELAY_GO_DIR / "armadillo-relay"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_for_port(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Go relay did not open {host}:{port} within {timeout}s")


@unittest.skipUnless(shutil.which("go") is not None, "go toolchain not installed")
class TestGoRelayInterop(unittest.TestCase):
    """End-to-end v2 protocol interoperability against the compiled Go relay binary."""

    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["go", "build", "-o", str(RELAY_BINARY), "."],
            cwd=RELAY_GO_DIR,
            check=True,
            capture_output=True,
            text=True,
        )

    def test_v2_handshake_safety_numbers_padding_and_rekey_over_go_relay(self) -> None:
        """Verify two Python v2 SecureClients complete handshake, messaging, and rekey via Go relay."""
        port = _find_free_port()
        proc = subprocess.Popen(
            [str(RELAY_BINARY), "--host", "127.0.0.1", "--port", str(port)],
            cwd=RELAY_GO_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        alice: SecureClient | None = None
        bob: SecureClient | None = None
        try:
            _wait_for_port("127.0.0.1", port)

            alice_key = mldsa.MLDSA65PrivateKey.generate()
            bob_key = mldsa.MLDSA65PrivateKey.generate()
            alice_queue: list[dict[str, str]] = []
            bob_queue: list[dict[str, str]] = []

            alice = SecureClient(
                alice_queue,
                identity_private_key=alice_key,
                peer_identity_public_key=bob_key.public_key(),
                rekey_interval=3,
            )
            bob = SecureClient(
                bob_queue,
                inbound_role="user",
                responder=lambda text: f"go-ack:{text}",
                identity_private_key=bob_key,
                peer_identity_public_key=alice_key.public_key(),
            )

            t_alice = threading.Thread(
                target=alice.connect,
                kwargs={"port": port, "role": "Alice (Initiator)", "max_retries": 5},
                daemon=True,
            )
            t_bob = threading.Thread(
                target=bob.connect,
                kwargs={"port": port, "role": "Bob (Responder)", "max_retries": 5},
                daemon=True,
            )
            t_alice.start()
            time.sleep(0.05)
            t_bob.start()
            t_alice.join(timeout=5)
            t_bob.join(timeout=5)

            self.assertIsNotNone(alice.safety_number)
            self.assertEqual(alice.safety_number, bob.safety_number)
            self.assertEqual(len(alice.safety_number.split(" ")), 12)
            self.assertEqual(alice.root_key, bob.root_key)
            initial_root = alice.root_key

            payloads = [
                "hi",
                "x" * 200,
                "padded-bucket-1024-" + ("A" * 300),
                "rekey-boundary-3",
                "post-rekey-epoch-1-a",
                "post-rekey-epoch-1-b",
                "post-rekey-epoch-2-final",
            ]
            for idx, msg in enumerate(payloads):
                alice_queue.append({"role": "user", "content": msg})
                alice.send_message(msg)
                if idx in (2, 5):
                    time.sleep(0.08)

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                bob_got = [m["content"] for m in bob_queue if m.get("role") == "user"]
                alice_got = [m["content"] for m in alice_queue if m.get("role") == "assistant"]
                if len(bob_got) == len(payloads) and len(alice_got) == len(payloads):
                    break
                time.sleep(0.05)

            bob_got = [m["content"] for m in bob_queue if m.get("role") == "user"]
            alice_got = [m["content"] for m in alice_queue if m.get("role") == "assistant"]
            self.assertEqual(bob_got, payloads)
            self.assertEqual(alice_got, [f"go-ack:{msg}" for msg in payloads])

            # Confirm bucket padding produced identical 272B ciphertexts for "hi" and 200B msg
            sent_cryptos = [m["crypto"] for m in alice_queue if "crypto" in m]
            self.assertEqual(
                len(bytes.fromhex(sent_cryptos[0]["ciphertext"])),
                len(bytes.fromhex(sent_cryptos[1]["ciphertext"])),
            )

            # Confirm periodic ML-KEM-768 rekeys succeeded through the Go relay
            self.assertGreaterEqual(alice.send_epoch, 2)
            self.assertEqual(alice.send_epoch, bob.recv_epoch)
            self.assertEqual(bob.send_epoch, alice.recv_epoch)
            self.assertNotEqual(alice.root_key, initial_root)
            self.assertEqual(alice.root_key, bob.root_key)
        finally:
            if alice is not None:
                alice.close()
            if bob is not None:
                bob.close()
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            if proc.stdout is not None:
                startup_output = proc.stdout.read()
                proc.stdout.close()
                self.assertIn("experimental research prototype", startup_output)


if __name__ == "__main__":
    unittest.main()

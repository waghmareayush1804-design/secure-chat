"""Unit tests for Bob AI responder and automated agent."""

import socket
import threading
import time
import unittest

import bob_agent
import bob_ai
import server


class TestBobAgent(unittest.TestCase):
    """Test Bob agent automation and AI fallback response generator."""

    def test_generate_response_offline_fallback(self):
        """Verify fallback behavior when local Ollama daemon is unreachable (no raw echo)."""
        response = bob_ai.generate_response("test prompt", model="nonexistent-test-model")
        self.assertIn("Offline", response)
        self.assertIn("nonexistent-test-model", response)
        self.assertNotIn("test prompt", response)

    def test_generate_response_no_ai_and_cli_flags(self):
        """Verify --no-ai mode and CLI parser flags without invoking Ollama."""
        response = bob_ai.generate_response("hello bob", no_ai=True)
        self.assertIn("[Bob --no-ai]", response)
        self.assertIn("9 sanitized chars", response)
        self.assertNotIn("hello bob", response)

        args = bob_ai.build_arg_parser("test").parse_args(
            [
                "--no-ai",
                "--model",
                "qwen2.5",
                "--host",
                "127.0.0.2",
                "--port",
                "5555",
                "--identity-key",
                "/tmp/bob.key",
            ]
        )
        self.assertTrue(args.no_ai)
        self.assertEqual(args.model, "qwen2.5")
        self.assertEqual(args.host, "127.0.0.2")
        self.assertEqual(args.port, 5555)
        self.assertEqual(args.identity_key, "/tmp/bob.key")

    def test_connect_to_router_refused(self):
        """Verify connect_to_router raises ConnectionRefusedError when server is offline."""
        # Find unused port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            unused_port = probe.getsockname()[1]

        with self.assertRaises(ConnectionRefusedError):
            bob_agent.connect_to_router(host="127.0.0.1", port=unused_port, max_retries=2)

    def test_connect_to_router_success(self):
        """Verify connect_to_router succeeds when relay is online."""
        stop_event = threading.Event()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        server_thread = threading.Thread(
            target=server.run_server,
            kwargs={"host": "127.0.0.1", "port": port, "stop_event": stop_event},
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.15)

        # Connect Alice as initiator in background so handshake completes
        from crypto_client import SecureClient
        alice = SecureClient([])
        alice_thread = threading.Thread(
            target=alice.connect,
            kwargs={"port": port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        alice_thread.start()

        # Connect Bob in --no-ai mode
        bob_client = bob_agent.connect_to_router(
            host="127.0.0.1", port=port, max_retries=5, no_ai=True
        )
        self.assertIsNotNone(bob_client)
        self.assertIsNotNone(bob_client.aes_key)

        alice_thread.join(timeout=3)
        self.assertEqual(bob_client.aes_key, alice.aes_key)

        alice_queue = alice.message_queue
        alice.send_message("ping over encrypted relay")
        time.sleep(0.3)
        replies = [m["content"] for m in alice_queue if m.get("role") == "assistant"]
        self.assertEqual(len(replies), 1)
        self.assertIn("[Bob --no-ai]", replies[0])

        alice.close()
        bob_client.close()
        stop_event.set()


if __name__ == "__main__":
    unittest.main()

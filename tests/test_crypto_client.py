import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import server
from crypto_client import (
    PROTOCOL_VERSION,
    AuthenticationError,
    MsgType,
    PaddingError,
    ProtocolVersionError,
    SecureClient,
    _derive_message_step,
    compute_safety_number,
    load_or_create_identity_key,
    pack_v2_frame,
    pad_payload,
    parse_send_jitter,
    public_key_raw_bytes,
    unpack_v2_frame,
    unpad_payload,
)


class TestCryptoPrimitives(unittest.TestCase):
    """Test offline cryptographic primitives without network sockets."""

    def test_direct_crypto_primitives(self):
        """Verify underlying X25519, ML-KEM-768, and HKDF-SHA256 operations."""
        # 1. Alice generates keys
        alice_x25519 = x25519.X25519PrivateKey.generate()
        alice_mlkem = mlkem.MLKEM768PrivateKey.generate()
        alice_x25519_pub_bytes = alice_x25519.public_key().public_bytes_raw()
        alice_mlkem_pub_bytes = alice_mlkem.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

        self.assertEqual(len(alice_x25519_pub_bytes), 32)
        self.assertEqual(len(alice_mlkem_pub_bytes), 1184)

        # 2. Bob encapsulates ML-KEM and generates X25519
        bob_x25519 = x25519.X25519PrivateKey.generate()
        bob_x25519_pub_bytes = bob_x25519.public_key().public_bytes_raw()

        alice_mlkem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(alice_mlkem_pub_bytes)
        pq_secret_bob, ciphertext = alice_mlkem_pub.encapsulate()
        self.assertEqual(len(ciphertext), 1088)
        self.assertEqual(len(pq_secret_bob), 32)

        # 3. Both exchange classical keys
        classical_bob = bob_x25519.exchange(x25519.X25519PublicKey.from_public_bytes(alice_x25519_pub_bytes))
        classical_alice = alice_x25519.exchange(x25519.X25519PublicKey.from_public_bytes(bob_x25519_pub_bytes))
        self.assertEqual(classical_bob, classical_alice)

        # 4. Alice decapsulates quantum ciphertext
        pq_secret_alice = alice_mlkem.decapsulate(ciphertext)
        self.assertEqual(pq_secret_bob, pq_secret_alice)

        # 5. HKDF derive symmetric key
        hkdf_alice = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"pq-hybrid-v1")
        key_alice = hkdf_alice.derive(classical_alice + pq_secret_alice)

        hkdf_bob = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"pq-hybrid-v1")
        key_bob = hkdf_bob.derive(classical_bob + pq_secret_bob)

        self.assertEqual(len(key_alice), 32)
        self.assertEqual(key_alice, key_bob)

    def test_tamper_detection(self):
        """Verify that tampering with ciphertext triggers an integrity alert."""
        alice_queue = []
        alice = SecureClient(alice_queue)
        aes_key = os.urandom(32)
        alice.aes_key = aes_key

        # Valid encryption
        aesgcm = AESGCM(aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, b"Secret document", None)

        # Corrupt one bit in ciphertext
        corrupted_ciphertext = bytearray(ciphertext)
        corrupted_ciphertext[0] ^= 0x01
        corrupted_ciphertext = bytes(corrupted_ciphertext)

        # Decrypting corrupted ciphertext must raise InvalidTag
        with self.assertRaises(InvalidTag):
            aesgcm.decrypt(nonce, corrupted_ciphertext, None)

        # Corrupted nonce must raise InvalidTag
        corrupted_nonce = bytearray(nonce)
        corrupted_nonce[0] ^= 0x01
        with self.assertRaises(InvalidTag):
            aesgcm.decrypt(bytes(corrupted_nonce), ciphertext, None)

        alice.close()

    def test_v2_framing_rejects_non_v2_version(self):
        """Verify pack/unpack v2 framing and hard-rejection of v1/unknown version bytes."""
        frame = pack_v2_frame(MsgType.DATA, b"cipher", epoch=2, seq=7, flags=1)
        header, msg_type, flags, epoch, seq, payload = unpack_v2_frame(frame)
        self.assertEqual(len(header), 15)
        self.assertEqual(msg_type, MsgType.DATA)
        self.assertEqual(flags, 1)
        self.assertEqual(epoch, 2)
        self.assertEqual(seq, 7)
        self.assertEqual(payload, b"cipher")

        for bad_version in (0x00, 0x01, 0x03, 0xFF):
            downgraded = bytes([bad_version]) + frame[1:]
            with self.assertRaises(ProtocolVersionError):
                unpack_v2_frame(downgraded)

    def test_identity_key_persistence_and_safety_number(self):
        """Verify ML-DSA-65 key persistence (0600) and symmetric safety numbers."""
        with tempfile.TemporaryDirectory() as tmpdir:
            key_file = Path(tmpdir) / "keys" / "alice.key"
            k1 = load_or_create_identity_key(key_file)
            k2 = load_or_create_identity_key(key_file)
            self.assertEqual(
                public_key_raw_bytes(k1.public_key()),
                public_key_raw_bytes(k2.public_key()),
            )
            self.assertEqual(key_file.stat().st_mode & 0o777, 0o600)

        alice_pub = public_key_raw_bytes(mldsa.MLDSA65PrivateKey.generate().public_key())
        bob_pub = public_key_raw_bytes(mldsa.MLDSA65PrivateKey.generate().public_key())
        carol_pub = public_key_raw_bytes(mldsa.MLDSA65PrivateKey.generate().public_key())

        sn_ab = compute_safety_number(alice_pub, bob_pub)
        sn_ba = compute_safety_number(bob_pub, alice_pub)
        sn_ac = compute_safety_number(alice_pub, carol_pub)

        self.assertEqual(sn_ab, sn_ba)
        self.assertNotEqual(sn_ab, sn_ac)
        self.assertEqual(len(sn_ab.split(" ")), 12)
        self.assertTrue(all(len(group) == 5 and group.isdigit() for group in sn_ab.split(" ")))

    def test_fixed_bucket_padding_boundaries_and_malformed_rejection(self):
        """Verify exact padding bucket boundaries, roundtrips, and malformed length rejection."""
        cases = [
            (0, 256),
            (2, 256),
            (252, 256),
            (253, 1024),
            (1020, 1024),
            (1021, 4096),
            (4092, 4096),
            (4093, 16384),
            (16380, 16384),
            (16381, 65536),
            (65532, 65536),
            (65533, 131072),
            (70000, 131072),
        ]
        for raw_len, expected_bucket in cases:
            raw = b"a" * raw_len
            padded = pad_payload(raw)
            self.assertEqual(len(padded), expected_bucket, f"failed for raw_len={raw_len}")
            self.assertEqual(unpad_payload(padded), raw)

        # Malformed inner envelopes must raise PaddingError
        with self.assertRaises(PaddingError):
            unpad_payload(b"abc")
        with self.assertRaises(PaddingError):
            unpad_payload(struct.pack(">I", 253) + os.urandom(252))
        with self.assertRaises(PaddingError):
            unpad_payload(struct.pack(">I", 0xFFFFFFFF) + os.urandom(252))

    def test_parse_send_jitter_config(self):
        """Verify send jitter config parser accepts valid forms and rejects invalid bounds."""
        self.assertIsNone(parse_send_jitter(None))
        self.assertIsNone(parse_send_jitter(""))
        self.assertIsNone(parse_send_jitter("0"))
        self.assertIsNone(parse_send_jitter((0, 0)))
        self.assertEqual(parse_send_jitter(25), (0, 25))
        self.assertEqual(parse_send_jitter("25"), (0, 25))
        self.assertEqual(parse_send_jitter("10,50"), (10, 50))
        self.assertEqual(parse_send_jitter("10-50"), (10, 50))
        self.assertEqual(parse_send_jitter((5, 15)), (5, 15))

        for bad in ("-1,10", "50,10", "1,2,3", (-1, 5), (20, 10), "abc"):
            with self.assertRaises(ValueError):
                parse_send_jitter(bad)


class TestCryptoClientNetwork(unittest.TestCase):
    """Test SecureClient network protocol and message relaying."""

    def setUp(self):
        self.stop_event = threading.Event()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]

        self.server_thread = threading.Thread(
            target=server.run_server,
            kwargs={"host": "127.0.0.1", "port": self.port, "stop_event": self.stop_event},
            daemon=True,
        )
        self.server_thread.start()
        time.sleep(0.15)

    def tearDown(self):
        self.stop_event.set()
        time.sleep(0.1)

    def test_hybrid_handshake_and_secure_messaging(self):
        """Test full network handshake and bidirectional encrypted messaging."""
        alice_queue = []
        bob_queue = []
        alice_activity = []
        bob_activity = []

        alice = SecureClient(alice_queue, activity_queue=alice_activity)
        bob = SecureClient(
            bob_queue,
            activity_queue=bob_activity,
            inbound_role="user",
            responder=lambda text: f"Processed: {text.upper()}",
        )

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )

        t_alice.start()
        time.sleep(0.05)
        t_bob.start()

        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        self.assertIsNotNone(alice.aes_key)
        self.assertIsNotNone(bob.aes_key)
        self.assertEqual(alice.aes_key, bob.aes_key)

        # Send message from Alice
        alice.send_message("quantum-safe secret payload")
        time.sleep(0.4)

        # Verify Bob received and decrypted the message
        received_by_bob = [m for m in bob_queue if m.get("role") == "user"]
        self.assertTrue(len(received_by_bob) >= 1)
        self.assertEqual(received_by_bob[0]["content"], "quantum-safe secret payload")

        # Verify Alice received Bob's automated response
        received_by_alice = [m for m in alice_queue if m.get("role") == "assistant"]
        self.assertTrue(len(received_by_alice) >= 1)
        self.assertEqual(received_by_alice[0]["content"], "Processed: QUANTUM-SAFE SECRET PAYLOAD")

        # Verify activity tracking logged key derivation events
        alice_titles = [e.get("title") for e in alice_activity]
        self.assertIn("Hybrid key material mixed", alice_titles)
        self.assertIn("HKDF derived session key", alice_titles)
        self.assertIn("AES-256-GCM encrypted", alice_titles)

        alice.close()
        bob.close()

    def test_rapid_successive_messages(self):
        """Verify multiple messages sent without pauses are preserved and decrypted."""
        alice_queue, bob_queue = [], []
        alice = SecureClient(alice_queue)
        bob = SecureClient(bob_queue, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        # Send 5 messages in immediate succession
        for i in range(5):
            alice.send_message(f"Rapid Packet #{i}")

        time.sleep(0.4)

        user_messages = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(len(user_messages), 5)
        for i in range(5):
            self.assertEqual(user_messages[i], f"Rapid Packet #{i}")

        # Ensure no tamper alarms were falsely triggered
        tamper_alarms = [m for m in bob_queue if "Tamper detected" in m.get("content", "")]
        self.assertEqual(len(tamper_alarms), 0)

        alice.close()
        bob.close()

    def test_large_message_payload(self):
        """Verify messages larger than socket buffer size (64KB) are reassembled accurately."""
        alice_queue, bob_queue = [], []
        alice = SecureClient(alice_queue)
        bob = SecureClient(bob_queue, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        large_text = "ARMADILLO-SECURE-PAYLOAD-" * 2500  # ~62.5 KB
        alice.send_message(large_text)
        time.sleep(0.5)

        user_messages = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(len(user_messages), 1)
        self.assertEqual(user_messages[0], large_text)

        alice.close()
        bob.close()

    def test_network_tamper_resilience(self):
        """Verify corrupted network packets alert without permanently destroying connection."""
        alice_queue, bob_queue = [], []
        bob_activity = []
        alice = SecureClient(alice_queue)
        bob = SecureClient(bob_queue, activity_queue=bob_activity, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        # 1. Send valid message
        alice.send_message("Pre-tamper message")
        time.sleep(0.2)

        # 2. Inject corrupted framed packet directly through Alice's connection
        corrupted_payload = os.urandom(48)
        framed_bad = struct.pack(">I", len(corrupted_payload)) + corrupted_payload
        alice.conn.sendall(framed_bad)
        time.sleep(0.2)

        # 3. Send valid message after corruption
        alice.send_message("Post-tamper message")
        time.sleep(0.3)

        # Confirm both valid messages were decoded
        user_messages = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(user_messages, ["Pre-tamper message", "Post-tamper message"])

        # Confirm tamper event was logged in queue and telemetry
        system_warnings = [m["content"] for m in bob_queue if "Tamper detected" in m.get("content", "")]
        self.assertTrue(len(system_warnings) >= 1)

        tamper_events = [e for e in bob_activity if e.get("kind") == "tamper_alert"]
        self.assertTrue(len(tamper_events) >= 1)

        alice.close()
        bob.close()

    def test_v1_downgrade_packet_hard_rejected(self):
        """Verify live v2 session rejects v1 (0x01) framed packets without decrypting."""
        alice_queue, bob_queue = [], []
        bob_activity = []
        alice = SecureClient(alice_queue)
        bob = SecureClient(bob_queue, activity_queue=bob_activity, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        v1_like_packet = bytes([0x01]) + os.urandom(32)
        alice.conn.sendall(struct.pack(">I", len(v1_like_packet)) + v1_like_packet)
        time.sleep(0.25)

        tamper_events = [e for e in bob_activity if e.get("kind") == "tamper_alert"]
        self.assertTrue(len(tamper_events) >= 1)
        self.assertIn("only v2", tamper_events[0]["detail"])
        self.assertEqual([m for m in bob_queue if m.get("role") == "user"], [])

        alice.close()
        bob.close()

    def test_mldsa65_auth_pinning_and_safety_numbers(self):
        """Verify ML-DSA-65 pinned peer authentication succeeds and mismatch fails."""
        alice_key = mldsa.MLDSA65PrivateKey.generate()
        bob_key = mldsa.MLDSA65PrivateKey.generate()
        wrong_key = mldsa.MLDSA65PrivateKey.generate()

        alice = SecureClient(
            [],
            identity_private_key=alice_key,
            peer_identity_public_key=bob_key.public_key(),
        )
        bob = SecureClient(
            [],
            inbound_role="user",
            identity_private_key=bob_key,
            peer_identity_public_key=alice_key.public_key(),
        )

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        self.assertIsNotNone(alice.safety_number)
        self.assertEqual(alice.safety_number, bob.safety_number)
        self.assertEqual(alice.peer_identity_public_bytes, public_key_raw_bytes(bob_key.public_key()))
        alice.close()
        bob.close()

        # Now test mismatched pinned key rejection
        alice_bad = SecureClient(
            [],
            identity_private_key=alice_key,
            peer_identity_public_key=wrong_key.public_key(),
        )
        bob_other = SecureClient([], identity_private_key=bob_key)
        errors: list[Exception] = []

        def run_alice_expect_fail():
            try:
                alice_bad.connect(port=self.port, role="Alice (Initiator)", max_retries=3)
            except Exception as exc:
                errors.append(exc)

        t1 = threading.Thread(target=run_alice_expect_fail, daemon=True)
        t2 = threading.Thread(
            target=bob_other.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t1.start()
        time.sleep(0.05)
        t2.start()
        t1.join(timeout=4)
        t2.join(timeout=4)

        self.assertTrue(any(isinstance(err, AuthenticationError) for err in errors))
        alice_bad.close()
        bob_other.close()

    def test_symmetric_ratchet_deterministic_nonces_and_replay_rejection(self):
        """Verify per-message deterministic nonces never repeat and replays are rejected."""
        alice_queue, bob_queue, bob_activity = [], [], []
        alice = SecureClient(alice_queue, rekey_interval=0)
        bob = SecureClient(bob_queue, activity_queue=bob_activity, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        for i in range(4):
            alice_queue.append({"role": "user", "content": f"msg-{i}"})
            alice.send_message(f"msg-{i}")
        time.sleep(0.4)

        sent_cryptos = [m["crypto"] for m in alice_queue if "crypto" in m]
        self.assertEqual(len(sent_cryptos), 4)
        nonces = [c["nonce"] for c in sent_cryptos]
        self.assertEqual(len(set(nonces)), 4)
        self.assertEqual([c["seq"] for c in sent_cryptos], [0, 1, 2, 3])
        self.assertEqual(alice.send_seq, 4)

        # Replay packet seq=0 directly on the wire
        first = sent_cryptos[0]
        replay_header = struct.pack(">BBBIQ", PROTOCOL_VERSION, int(MsgType.DATA), 0, first["epoch"], first["seq"])
        replay_frame = replay_header + bytes.fromhex(first["ciphertext"])
        alice.conn.sendall(struct.pack(">I", len(replay_frame)) + replay_frame)
        time.sleep(0.25)

        user_msgs = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(user_msgs, ["msg-0", "msg-1", "msg-2", "msg-3"])
        tamper_events = [e for e in bob_activity if e.get("kind") == "tamper_alert"]
        self.assertTrue(len(tamper_events) >= 1)

        alice.close()
        bob.close()

    def test_periodic_mlkem768_rekey_and_epoch_progression(self):
        """Verify Alice-initiated automatic and manual ML-KEM-768 rekeys without dropped frames."""
        alice_queue, bob_queue = [], []
        alice = SecureClient(alice_queue, rekey_interval=3)
        bob = SecureClient(
            bob_queue,
            inbound_role="user",
            responder=lambda text: f"ack:{text}",
        )

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        with self.assertRaises(RuntimeError):
            bob.rekey()

        initial_root = alice.root_key
        # Send 3 messages to trigger automatic rekey to epoch 1, then send more across epoch 1 -> 2
        for i in range(7):
            alice.send_message(f"ratchet-{i}")
            time.sleep(0.08)

        time.sleep(0.5)
        self.assertGreaterEqual(alice.send_epoch, 2)
        self.assertEqual(alice.send_epoch, bob.recv_epoch)
        self.assertEqual(bob.send_epoch, alice.recv_epoch)
        self.assertNotEqual(alice.root_key, initial_root)
        self.assertEqual(alice.root_key, bob.root_key)

        bob_received = [m["content"] for m in bob_queue if m.get("role") == "user"]
        alice_received = [m["content"] for m in alice_queue if m.get("role") == "assistant"]
        self.assertEqual(bob_received, [f"ratchet-{i}" for i in range(7)])
        self.assertEqual(alice_received, [f"ack:ratchet-{i}" for i in range(7)])

        # Explicit synchronous rekey
        prev_epoch = alice.send_epoch
        alice.rekey(wait=True, timeout=3.0)
        self.assertEqual(alice.send_epoch, prev_epoch + 1)
        alice.send_message("post-explicit-rekey")
        time.sleep(0.3)
        self.assertIn("post-explicit-rekey", [m["content"] for m in bob_queue if m.get("role") == "user"])
        self.assertEqual(bob.recv_epoch, prev_epoch + 1)

        alice.close()
        bob.close()

    def test_padded_wire_frame_sizes_and_over_64kb_payload(self):
        """Verify different messages in one bucket emit identical ciphertext sizes and >64KB works."""
        alice_queue, bob_queue = [], []
        alice = SecureClient(alice_queue, rekey_interval=0)
        bob = SecureClient(bob_queue, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        short_msg = "hi"
        medium_in_same_bucket = "x" * 200
        over_64kb_msg = "Z" * 70000

        for msg in (short_msg, medium_in_same_bucket, over_64kb_msg):
            alice_queue.append({"role": "user", "content": msg})
            alice.send_message(msg)
        time.sleep(0.6)

        sent_cryptos = [m["crypto"] for m in alice_queue if "crypto" in m]
        self.assertEqual(len(sent_cryptos), 3)
        ct_len_short = len(bytes.fromhex(sent_cryptos[0]["ciphertext"]))
        ct_len_200 = len(bytes.fromhex(sent_cryptos[1]["ciphertext"]))
        ct_len_large = len(bytes.fromhex(sent_cryptos[2]["ciphertext"]))

        # Both fit in 256-byte bucket -> identical on-wire ciphertext (256B + 16B GCM tag)
        self.assertEqual(ct_len_short, 256 + 16)
        self.assertEqual(ct_len_200, 256 + 16)
        self.assertEqual(ct_len_short, ct_len_200)
        # 70,000B payload pads to 131,072B bucket -> 131,072B + 16B GCM tag
        self.assertEqual(ct_len_large, 131072 + 16)

        received = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(received, [short_msg, medium_in_same_bucket, over_64kb_msg])

        alice.close()
        bob.close()

    def test_malformed_inner_length_rejected_over_wire(self):
        """Verify an authenticated frame carrying an invalid inner length triggers PaddingError."""
        alice_queue, bob_queue, bob_activity = [], [], []
        alice = SecureClient(alice_queue, rekey_interval=0)
        bob = SecureClient(bob_queue, activity_queue=bob_activity, inbound_role="user")

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        # Craft a valid AEAD packet whose inner envelope claims plaintext_len=999 in a 256B bucket
        next_chain, msg_key, nonce = _derive_message_step(
            alice.send_chain_key, b"a2b", alice.send_epoch, alice.send_seq
        )
        bad_inner = struct.pack(">I", 999) + (b"B" * 252)
        header = pack_v2_frame(MsgType.DATA, b"", epoch=alice.send_epoch, seq=alice.send_seq, flags=1)
        bad_ct = AESGCM(msg_key).encrypt(nonce, bad_inner, associated_data=header)
        alice.send_chain_key = next_chain
        alice.send_seq += 1
        alice._send_frame(header + bad_ct)
        time.sleep(0.25)

        tamper_events = [e for e in bob_activity if e.get("kind") == "tamper_alert"]
        self.assertTrue(len(tamper_events) >= 1)
        self.assertIn("Malformed inner envelope", tamper_events[0]["detail"])
        self.assertEqual([m for m in bob_queue if m.get("role") == "user"], [])

        alice.close()
        bob.close()

    def test_send_jitter_preserves_order_and_clean_shutdown(self):
        """Verify FIFO jitter worker preserves strict seq order across rekey and closes fast."""
        alice_queue, bob_queue = [], []
        alice = SecureClient(alice_queue, rekey_interval=4, send_jitter_ms=(5, 15))
        bob = SecureClient(bob_queue, inbound_role="user", send_jitter_ms=(5, 12))

        t_alice = threading.Thread(
            target=alice.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t_bob = threading.Thread(
            target=bob.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t_alice.start()
        time.sleep(0.05)
        t_bob.start()
        t_alice.join(timeout=4)
        t_bob.join(timeout=4)

        for i in range(10):
            alice.send_message(f"jitter-{i}")

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            received = [m["content"] for m in bob_queue if m.get("role") == "user"]
            if len(received) == 10:
                break
            time.sleep(0.05)

        received = [m["content"] for m in bob_queue if m.get("role") == "user"]
        self.assertEqual(received, [f"jitter-{i}" for i in range(10)])

        # Wait for the jittered ML-KEM-768 rekey roundtrip to complete, then send in epoch >= 1
        rekey_deadline = time.monotonic() + 3.0
        while time.monotonic() < rekey_deadline and alice.send_epoch < 1:
            time.sleep(0.02)
        self.assertGreaterEqual(alice.send_epoch, 1)

        alice.send_message("post-rekey-jitter")
        post_deadline = time.monotonic() + 3.0
        while time.monotonic() < post_deadline:
            if any(m.get("content") == "post-rekey-jitter" for m in bob_queue):
                break
            time.sleep(0.02)
        self.assertGreaterEqual(bob.recv_epoch, 1)

        alice.close()
        bob.close()

        # Verify close() wakes a sleeping outbound worker with a multi-second jitter delay
        alice_slow = SecureClient([], rekey_interval=0, send_jitter_ms=(5000, 10000))
        bob_slow = SecureClient([], inbound_role="user")
        t1 = threading.Thread(
            target=alice_slow.connect,
            kwargs={"port": self.port, "role": "Alice (Initiator)", "max_retries": 3},
            daemon=True,
        )
        t2 = threading.Thread(
            target=bob_slow.connect,
            kwargs={"port": self.port, "role": "Bob (Responder)", "max_retries": 3},
            daemon=True,
        )
        t1.start()
        time.sleep(0.05)
        t2.start()
        t1.join(timeout=4)
        t2.join(timeout=4)

        alice_slow.send_message("should-interrupt-on-close")
        time.sleep(0.05)
        start = time.monotonic()
        alice_slow.close()
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.0)
        if alice_slow._outbound_worker is not None:
            self.assertFalse(alice_slow._outbound_worker.is_alive())
        bob_slow.close()


if __name__ == "__main__":
    unittest.main()

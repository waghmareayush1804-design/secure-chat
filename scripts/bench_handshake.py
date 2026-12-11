"""Benchmark v2 hybrid handshake, symmetric ratchet + padding, and ML-KEM-768 rekey latency."""

from __future__ import annotations

import argparse
import logging
import math
import socket
import statistics
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import server  # noqa: E402
from crypto_client import (  # noqa: E402
    FLAG_PADDED,
    MsgType,
    SecureClient,
    _derive_message_step,
    pack_v2_frame,
    pad_payload,
    unpack_v2_frame,
    unpad_payload,
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1)
    return sorted_vals[max(0, idx)]


def _summarize(name: str, samples_ms: list[float]) -> dict[str, float | str | int]:
    ordered = sorted(samples_ms)
    return {
        "name": name,
        "iters": len(ordered),
        "min_ms": ordered[0],
        "mean_ms": statistics.mean(ordered),
        "p50_ms": _percentile(ordered, 50.0),
        "p95_ms": _percentile(ordered, 95.0),
        "max_ms": ordered[-1],
    }


def _start_relay() -> tuple[int, threading.Event]:
    stop_event = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    threading.Thread(
        target=server.run_server,
        kwargs={"host": "127.0.0.1", "port": port, "stop_event": stop_event},
        daemon=True,
    ).start()
    time.sleep(0.1)
    return port, stop_event


def bench_v2_handshake(iters: int) -> dict[str, float | str | int]:
    """Measure full TCP v2 handshake (X25519 + ML-KEM-768 + ML-DSA-65 + HKDF)."""
    alice_id = mldsa.MLDSA65PrivateKey.generate()
    bob_id = mldsa.MLDSA65PrivateKey.generate()
    samples_ms: list[float] = []

    for _ in range(iters):
        port, stop_event = _start_relay()
        alice = SecureClient(
            [], identity_private_key=alice_id, peer_identity_public_key=bob_id.public_key()
        )
        bob = SecureClient(
            [], identity_private_key=bob_id, peer_identity_public_key=alice_id.public_key()
        )

        t0 = time.perf_counter()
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
        t_b.start()
        t_a.join(timeout=5)
        t_b.join(timeout=5)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        samples_ms.append(elapsed_ms)

        alice.close()
        bob.close()
        stop_event.set()
        time.sleep(0.02)

    return _summarize("v2 Hybrid Handshake (TCP)", samples_ms)


def bench_symmetric_ratchet_and_padding(iters: int) -> dict[str, float | str | int]:
    """Measure per-message HKDF ratchet + bucket pad + AES-GCM encrypt/decrypt + unpad."""
    chain_a = b"\x11" * 32
    chain_b = b"\x11" * 32
    payload = b"Project Armadillo benchmark payload (256B bucket)"
    samples_ms: list[float] = []

    for seq in range(iters):
        t0 = time.perf_counter()
        padded = pad_payload(payload)
        chain_a, msg_key_a, nonce_a = _derive_message_step(chain_a, b"a2b", 0, seq)
        frame = pack_v2_frame(MsgType.DATA, b"", epoch=0, seq=seq, flags=FLAG_PADDED)
        ct = AESGCM(msg_key_a).encrypt(nonce_a, padded, associated_data=frame)
        wire_frame = frame + ct

        header, _mtype, _flags, epoch, r_seq, r_ct = unpack_v2_frame(wire_frame)
        chain_b, msg_key_b, nonce_b = _derive_message_step(chain_b, b"a2b", epoch, r_seq)
        dec_padded = AESGCM(msg_key_b).decrypt(nonce_b, r_ct, associated_data=header)
        recovered = unpad_payload(dec_padded)
        if recovered != payload:
            raise AssertionError("Benchmark roundtrip mismatch")
        samples_ms.append((time.perf_counter() - t0) * 1000.0)

    return _summarize("Ratchet + Pad + AES-GCM RT", samples_ms)


def bench_periodic_mlkem_rekey(iters: int) -> dict[str, float | str | int]:
    """Measure ML-KEM-768 periodic rekey roundtrip over loopback relay."""
    port, stop_event = _start_relay()
    alice = SecureClient([], rekey_interval=0)
    bob = SecureClient([], inbound_role="user")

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
    t_b.start()
    t_a.join(timeout=5)
    t_b.join(timeout=5)

    samples_ms: list[float] = []
    for _ in range(iters):
        t0 = time.perf_counter()
        alice.rekey(wait=True, timeout=5.0)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)

    alice.close()
    bob.close()
    stop_event.set()
    return _summarize("Periodic ML-KEM-768 Rekey", samples_ms)


def main() -> None:
    logging.getLogger("server").setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(description="Project Armadillo v2 cryptographic benchmarks")
    parser.add_argument("--handshake-iters", type=int, default=20)
    parser.add_argument("--ratchet-iters", type=int, default=1000)
    parser.add_argument("--rekey-iters", type=int, default=20)
    args = parser.parse_args()

    results = [
        bench_v2_handshake(args.handshake_iters),
        bench_symmetric_ratchet_and_padding(args.ratchet_iters),
        bench_periodic_mlkem_rekey(args.rekey_iters),
    ]

    print(
        f"{'Benchmark':<30} {'Iters':>6} {'Min(ms)':>9} {'Mean(ms)':>9} "
        f"{'P50(ms)':>9} {'P95(ms)':>9} {'Max(ms)':>9}"
    )
    print("-" * 86)
    for r in results:
        print(
            f"{r['name']:<30} {r['iters']:>6d} {r['min_ms']:>9.3f} {r['mean_ms']:>9.3f} "
            f"{r['p50_ms']:>9.3f} {r['p95_ms']:>9.3f} {r['max_ms']:>9.3f}"
        )


if __name__ == "__main__":
    main()

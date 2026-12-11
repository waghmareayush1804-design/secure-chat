"""Head-to-head benchmark comparing Python server.py vs. Go relay-go/armadillo-relay."""

from __future__ import annotations

import argparse
import math
import os
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RELAY_GO_DIR = REPO_ROOT / "relay-go"
GO_BINARY = RELAY_GO_DIR / "armadillo-relay"
U32 = struct.Struct(">I")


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
            time.sleep(0.03)
    raise TimeoutError(f"Relay did not bind {host}:{port} within {timeout}s")


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def _read_proc_rss_mb(pid: int) -> tuple[float, float]:
    """Return (steady_rss_mb, peak_rss_mb) from /proc/<pid>/status on Linux."""
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.exists():
        return 0.0, 0.0
    rss_kb = 0.0
    hwm_kb = 0.0
    for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("VmRSS:"):
            rss_kb = float(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm_kb = float(line.split()[1])
    return rss_kb / 1024.0, (hwm_kb or rss_kb) / 1024.0


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, math.ceil((pct / 100.0) * len(sorted_vals)) - 1)
    return sorted_vals[max(0, idx)]


def _start_relay_process(kind: str, port: int) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["RELAY_HOST"] = "127.0.0.1"
    env["RELAY_PORT"] = str(port)
    if kind == "python":
        cmd = [sys.executable, str(REPO_ROOT / "server.py")]
        cwd = REPO_ROOT
    elif kind == "go":
        cmd = [str(GO_BINARY), "--host", "127.0.0.1", "--port", str(port)]
        cwd = RELAY_GO_DIR
    else:
        raise ValueError(f"Unknown relay kind: {kind}")

    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _wait_for_port("127.0.0.1", port)
    return proc


def _bench_two_peer_latency(port: int, payload_bytes: int, iters: int) -> tuple[float, float, float]:
    s1 = socket.create_connection(("127.0.0.1", port))
    s2 = socket.create_connection(("127.0.0.1", port))
    s1.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s2.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    time.sleep(0.05)

    frame = U32.pack(payload_bytes) + (b"\xaa" * payload_bytes)
    frame_len = len(frame)
    samples_ms: list[float] = []

    try:
        for _ in range(iters):
            t0 = time.perf_counter()
            s1.sendall(frame)
            _read_exact(s2, frame_len)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
    finally:
        s1.close()
        s2.close()

    ordered = sorted(samples_ms)
    return statistics.mean(ordered), _percentile(ordered, 50.0), _percentile(ordered, 95.0)


def _bench_two_peer_throughput(port: int, payload_bytes: int, total_frames: int) -> tuple[float, float]:
    s1 = socket.create_connection(("127.0.0.1", port))
    s2 = socket.create_connection(("127.0.0.1", port))
    s1.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s2.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    time.sleep(0.05)

    frame = U32.pack(payload_bytes) + (b"\xbb" * payload_bytes)
    frame_len = len(frame)

    def sender() -> None:
        for _ in range(total_frames):
            s1.sendall(frame)

    def receiver() -> None:
        remaining = total_frames * frame_len
        while remaining > 0:
            chunk = s2.recv(min(65536, remaining))
            if not chunk:
                raise ConnectionError("Unexpected EOF during 2-peer throughput test")
            remaining -= len(chunk)

    t_recv = threading.Thread(target=receiver, daemon=True)
    t_send = threading.Thread(target=sender, daemon=True)

    t0 = time.perf_counter()
    t_recv.start()
    t_send.start()
    t_send.join(timeout=30)
    t_recv.join(timeout=30)
    elapsed = time.perf_counter() - t0

    s1.close()
    s2.close()

    frames_per_sec = total_frames / elapsed
    mb_per_sec = (total_frames * frame_len) / (1024.0 * 1024.0) / elapsed
    return frames_per_sec, mb_per_sec


def _bench_ten_peer_throughput(
    port: int, payload_bytes: int, frames_per_peer: int
) -> tuple[float, float]:
    num_peers = 10
    peers = [socket.create_connection(("127.0.0.1", port)) for _ in range(num_peers)]
    for sock in peers:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    time.sleep(0.08)

    frame = U32.pack(payload_bytes) + (b"\xcc" * payload_bytes)
    frame_len = len(frame)
    expected_bytes_per_peer = (num_peers - 1) * frames_per_peer * frame_len
    errors: list[Exception] = []

    def recv_worker(sock: socket.socket) -> None:
        remaining = expected_bytes_per_peer
        try:
            while remaining > 0:
                chunk = sock.recv(min(65536, remaining))
                if not chunk:
                    raise ConnectionError("Unexpected EOF during 10-peer throughput test")
                remaining -= len(chunk)
        except Exception as exc:
            errors.append(exc)

    def send_worker(sock: socket.socket) -> None:
        try:
            for _ in range(frames_per_peer):
                sock.sendall(frame)
        except Exception as exc:
            errors.append(exc)

    recv_threads = [threading.Thread(target=recv_worker, args=(s,), daemon=True) for s in peers]
    send_threads = [threading.Thread(target=send_worker, args=(s,), daemon=True) for s in peers]

    t0 = time.perf_counter()
    for t in recv_threads:
        t.start()
    for t in send_threads:
        t.start()
    for t in send_threads:
        t.join(timeout=30)
    for t in recv_threads:
        t.join(timeout=30)
    elapsed = time.perf_counter() - t0

    for sock in peers:
        sock.close()

    if errors:
        raise RuntimeError(f"10-peer benchmark encountered errors: {errors[0]}")

    total_delivered_frames = num_peers * (num_peers - 1) * frames_per_peer
    frames_per_sec = total_delivered_frames / elapsed
    mb_per_sec = (total_delivered_frames * frame_len) / (1024.0 * 1024.0) / elapsed
    return frames_per_sec, mb_per_sec


def benchmark_relay(
    kind: str,
    payload_bytes: int,
    lat_iters: int,
    two_peer_frames: int,
    ten_peer_frames_each: int,
) -> dict[str, float | str]:
    port = _find_free_port()
    proc = _start_relay_process(kind, port)
    try:
        mean_ms, p50_ms, p95_ms = _bench_two_peer_latency(port, payload_bytes, lat_iters)
        tp2_fps, tp2_mbs = _bench_two_peer_throughput(port, payload_bytes, two_peer_frames)
        tp10_fps, tp10_mbs = _bench_ten_peer_throughput(port, payload_bytes, ten_peer_frames_each)
        steady_rss_mb, peak_rss_mb = _read_proc_rss_mb(proc.pid)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)

    return {
        "relay": "Python `server.py`" if kind == "python" else "Go `armadillo-relay`",
        "tp2_fps": tp2_fps,
        "tp2_mbs": tp2_mbs,
        "tp10_fps": tp10_fps,
        "tp10_mbs": tp10_mbs,
        "lat_mean_ms": mean_ms,
        "lat_p50_ms": p50_ms,
        "lat_p95_ms": p95_ms,
        "steady_rss_mb": steady_rss_mb,
        "peak_rss_mb": peak_rss_mb,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Head-to-head Python vs Go relay benchmark")
    parser.add_argument("--payload-bytes", type=int, default=1024)
    parser.add_argument("--latency-iters", type=int, default=500)
    parser.add_argument("--two-peer-frames", type=int, default=5000)
    parser.add_argument("--ten-peer-frames", type=int, default=300)
    args = parser.parse_args()

    if not GO_BINARY.exists():
        subprocess.run(
            ["go", "build", "-o", str(GO_BINARY), "."],
            cwd=RELAY_GO_DIR,
            check=True,
        )

    py_res = benchmark_relay(
        "python",
        args.payload_bytes,
        args.latency_iters,
        args.two_peer_frames,
        args.ten_peer_frames,
    )
    go_res = benchmark_relay(
        "go",
        args.payload_bytes,
        args.latency_iters,
        args.two_peer_frames,
        args.ten_peer_frames,
    )

    print(
        f"Workload: {args.payload_bytes}B payload ({args.payload_bytes + 4}B framed), "
        f"{args.latency_iters} latency samples, {args.two_peer_frames} 2-peer frames, "
        f"10 peers x {args.ten_peer_frames} frames ({10 * 9 * args.ten_peer_frames} delivered)\n"
    )
    print(
        "| Relay Implementation | 2-Peer (frames/s) | 2-Peer (MB/s) | "
        "10-Peer (frames/s) | 10-Peer (MB/s) | Latency Mean / P50 / P95 (ms) | "
        "RSS Steady / Peak (MB) |"
    )
    print("|---|---:|---:|---:|---:|---:|---:|")
    for row in (py_res, go_res):
        print(
            f"| {row['relay']} | {row['tp2_fps']:,.0f} | {row['tp2_mbs']:.2f} | "
            f"{row['tp10_fps']:,.0f} | {row['tp10_mbs']:.2f} | "
            f"{row['lat_mean_ms']:.3f} / {row['lat_p50_ms']:.3f} / {row['lat_p95_ms']:.3f} | "
            f"{row['steady_rss_mb']:.2f} / {row['peak_rss_mb']:.2f} |"
        )


if __name__ == "__main__":
    main()

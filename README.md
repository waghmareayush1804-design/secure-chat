# 🛡️ Project Armadillo (v2): Post-Quantum Zero-Knowledge Communications

[![CI](https://github.com/waghmareayush1804-design/secure-chat/actions/workflows/ci.yml/badge.svg)](https://github.com/waghmareayush1804-design/secure-chat/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Cryptography FIPS 203/204](https://img.shields.io/badge/ML--KEM--768%20%2B%20ML--DSA--65-NIST%20FIPS%20203%2F204-emerald.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![License: Proprietary](https://img.shields.io/badge/license-All%20Rights%20Reserved-lightgrey.svg)](LICENSE)

> **⚠️ Experimental Research Prototype:** Project Armadillo is an experimental research prototype and has not undergone an independent cryptographic audit. Do not rely on it for life-safety or production high-assurance communications.

An end-to-end encrypted, zero-knowledge communication system designed to neutralize **Harvest Now, Decrypt Later (HNDL)** attacks through the **Armadillo v2 protocol**: a mutually authenticated post-quantum hybrid exchange (**X25519 + ML-KEM-768** authenticated with **ML-DSA-65**), per-message symmetric ratcheting with periodic **ML-KEM-768** rekeying, metadata-resistant bucket padding and optional FIFO send jitter, a blind TCP relay, and prompt-injection-sandboxed local AI inference.

---

## 1. Problem Statement

Adversaries, hostile states, and corporate espionage operations routinely intercept, record, and archive vast volumes of encrypted public and private network communications. Although classical cryptography (RSA, ECDH, Diffie-Hellman) protects against classical attackers today, **Cryptographically Relevant Quantum Computers (CRQCs)** running **Shor's Algorithm** will solve discrete logarithms and prime factorization in polynomial time $\mathcal{O}((\log N)^3)$.

Under this **Harvest Now, Decrypt Later (HNDL)** attack vector, traffic protected only by classical public-key cryptography and archived today can be decrypted retroactively once CRQCs mature.

---

## 2. v2 Protocol Architecture

Armadillo v2 upgrades the original unauthenticated v1 exchange with strict version enforcement, post-quantum identity authentication, forward-secret ratcheting, and traffic-analysis resistance:

1. **Strict `0x02` Wire Framing (`crypto_client.py`):**
   - Every TCP frame carries a 4-byte length prefix (`>I`) followed by a 15-byte v2 header (`>BBBIQ`: `version=0x02`, `msg_type`, `flags`, `epoch`, `seq`).
   - Message types: `HELLO_INIT`, `HELLO_RESP`, `DATA`, `REKEY_KEM_INIT`, `REKEY_KEM_RESP`.
   - Any frame whose version byte is not `0x02` is **hard-rejected** (`ProtocolVersionError`) with no silent downgrade to v1.
   - The full 15-byte v2 header is bound as AES-256-GCM `associated_data` (`AAD`).
2. **ML-DSA-65 Mutual Authentication & 60-Digit Safety Numbers:**
   - Endpoints sign domain-separated `HELLO_INIT` and `HELLO_RESP` handshake transcripts using **ML-DSA-65 (NIST FIPS 204)** identity keys (ephemeral or persisted with `0600` permissions via `ARMADILLO_IDENTITY_KEY`).
   - Supports pinned peer public keys (`peer_identity_public_key`) and custom `peer_verifier` callbacks.
   - Derives a symmetric 60-digit (12 × 5-digit) **Peer Safety Number** from both raw ML-DSA-65 public keys for out-of-band verification in the Streamlit sidebar and CLI output.
3. **Hybrid Key Exchange (X25519 + ML-KEM-768):**
   - Combines classical **X25519** ECDH (`32B` pubkey) and **ML-KEM-768** (**NIST FIPS 203**, `1184B` pubkey, `1088B` ciphertext), bound to the handshake `transcript_hash` via HKDF-SHA256 (`armadillo-v2-root`) into separate directional `a2b` / `b2a` chain keys.
4. **Symmetric + Periodic ML-KEM-768 Ratchet:**
   - **Per-message symmetric ratchet:** Advances the directional chain key on every message and deterministically derives `(next_chain_key, msg_key, 12B nonce)` bound to `(direction, epoch, seq)` — guaranteeing a `(key, nonce)` pair is never reused.
   - **Replay & tamper protection:** Strict per-epoch monotonic `seq` checking rejects replayed or out-of-order frames (`ReplayError`), and receive state only advances after AEAD tag verification succeeds.
   - **Periodic ML-KEM-768 rekeying:** Tracks `send_epoch` and `recv_epoch` independently. Only the initiator (`Alice`) triggers automatic periodic (`rekey_interval=20`) or manual (`rekey()`) ML-KEM-768 rekeys over AEAD + ML-DSA-65 authenticated control frames; `Bob` retains the prior epoch's receive chain until `DATA` arrives in the new epoch so simultaneous rekeys cannot deadlock and in-flight frames are never dropped.
5. **Metadata Resistance (Fixed-Bucket Padding & Optional FIFO Send Jitter):**
   - **Fixed-bucket payload padding:** Plaintext is wrapped as `[4B plaintext_len][UTF-8 bytes][random padding]` padded up to `(256, 1024, 4096, 16384, 65536)` bytes (or the next `65536`-byte multiple above `65532` bytes) prior to AES-256-GCM encryption, hiding exact message lengths from the relay.
   - **Optional send jitter:** Setting `SEND_JITTER_MS` (e.g., `10,50`) or `send_jitter_ms=(min_ms, max_ms)` paces outbound frames via `secrets.randbelow()` on a dedicated FIFO worker thread without blocking `_receive_loop()` or reordering `seq` values.

```mermaid
sequenceDiagram
    autonumber
    participant Alice as Alice (Initiator)
    participant Relay as Blind TCP Relay (server.py)
    participant Bob as Bob (Responder)

    Alice->>Relay: v2 HELLO_INIT (nonce + X25519 pub + ML-KEM-768 pub + ML-DSA-65 pub + sig)
    Relay->>Bob: Forward opaque bytes
    Note over Bob: Verify ML-DSA-65 sig & pin<br/>Compute 60-digit Safety Number<br/>Encapsulate ML-KEM-768 secret
    Bob->>Relay: v2 HELLO_RESP (nonce + X25519 pub + ML-KEM-768 ct + ML-DSA-65 pub + sig)
    Relay->>Alice: Forward opaque bytes
    Note over Alice: Verify ML-DSA-65 sig & transcript<br/>Derive RK_0 + directional chains
    Alice<<->>Bob: AES-256-GCM (padded buckets, deterministic nonce, epoch/seq AAD)
    Note over Alice,Bob: Every N messages: Alice initiates REKEY_KEM_INIT <-> REKEY_KEM_RESP
```

---

## 3. Local AI Prompt-Injection Sandboxing & `--no-ai` Mode

Decrypted peer messages received by `bob_ai.py` and `bob_agent.py` pass through a defense-in-depth sandbox before reaching local Ollama (`ChatOllama`):

- **Input Normalization & Screening:** NFKC Unicode normalization, stripping of format/zero-width/bidi (`Cf`) and control (`Cc`, excluding `\n`/`\t`) characters, `4,000`-character cap, neutralization of spoofed envelope tags, and heuristic screening (`detect_injection_signals()`) for instruction overrides, role spoofing, delimiter breakouts, and secret/tool probes — without echoing untrusted prompts verbatim in fallback errors.
- **Randomized Per-Message Boundary Envelope:** Wraps sanitized text inside a fresh 128-bit `<UNTRUSTED_PEER_DATA_...>` tag paired with a strict data-only `SYSTEM_PROMPT` and zero bound tools/commands.
- **Output Guard:** Strips control chars, enforces a `2,000`-character response cap, and blocks responses that leak the randomized boundary token or system prompt snippets.
- **`--no-ai` Mode for Testers:** `langchain_ollama` is lazy-imported only when inference runs, so testers can run Bob without Ollama or `langchain-ollama`:

```bash
python3 bob_ai.py --no-ai --host 127.0.0.1 --port 5000
# Or with the automated responder agent:
python3 bob_agent.py --no-ai --host 127.0.0.1 --port 5000
```

Supported CLI flags on both `bob_ai.py` and `bob_agent.py`: `--no-ai`, `--model`, `--host`, `--port`, `--identity-key`.

---

## 4. Technology Stack

- **Language:** Python 3.11+ (Tested on Python 3.11–3.14)
- **Cryptography:** [`cryptography>=51.0.1`](https://cryptography.io/) (`MLDSA65`, `MLKEM768`, `X25519`, `HKDF`, `AESGCM`)
- **Frontend / Telemetry UI:** [Streamlit](https://streamlit.io/) (`Home.py`, `pages/1_Chat_Terminal.py`)
- **Local AI Inference:** [LangChain Ollama](https://github.com/langchain-ai/langchain) + [Ollama](https://ollama.com/) (`--no-ai` mode available without Ollama)
- **Steganography:** [Pillow (PIL)](https://pillow.readthedocs.io/) (`stegno code.py`)
- **Testing & Linting:** `pytest`, `unittest`, `ruff`

---

## 5. Installation and Setup

```bash
git clone https://github.com/waghmareayush1804-design/secure-chat.git
cd secure-chat

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
```

---

## 6. Running the Application

1. **Start the Blind Relay Server (Python or Go):**
   ```bash
   # Option A: Python reference relay
   ./scripts/run_relay.sh
   # Or: python3 server.py

   # Option B: Drop-in Go relay (stdlib-only, race-tested)
   make run-go-relay
   # Or build manually:
   cd relay-go && go build -o armadillo-relay .
   ./armadillo-relay --host 127.0.0.1 --port 5000 --max-clients 100 --max-frame-bytes 16777216
   ```
   To build stripped cross-platform Go release binaries (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/amd64`, `darwin/arm64`) with `SHA256SUMS.txt` into `relay-go/dist/`:
   ```bash
   make build-relay-release
   ```
2. **Start Bob's Responder (Ollama or `--no-ai`):**
   ```bash
   ./scripts/run_bob.sh
   # Or without Ollama: python3 bob_ai.py --no-ai
   ```
3. **Launch Alice's Streamlit Operator Terminal:**
   ```bash
   ./scripts/run_alice.sh
   # Or: streamlit run Home.py
   ```
   Open `http://localhost:8501`, click **Launch Secure Terminal**, and verify the 60-digit peer safety number in the sidebar.

---

## 7. Automated Tests, Offensive Security Suite & Benchmarks

Run the full test suite (37 tests: 28 unit/integration tests, 8 offensive security simulations, and Python ↔ Go v2 interop) and linter inside `.venv`:

```bash
ruff check .
pytest -v tests/
```

Run the Go relay static checks and race-detector suite:

```bash
cd relay-go
go vet ./...
go test -race -v ./...
```

Run only the automated offensive security simulation suite (`tests/attack_sim/`):

```bash
pytest -v tests/attack_sim/
```

- `tests/attack_sim/test_mitm.py` — Rogue relay ephemeral key tampering (`AuthenticationError`), forged ML-DSA-65 identity substitution against pinned keys, and divergent safety numbers under active unpinned MITM.
- `tests/attack_sim/test_replay.py` — Wire capture and replay of encrypted `DATA`, `REKEY_KEM_INIT`, and `REKEY_KEM_RESP` frames rejected by epoch/sequence tracking.
- `tests/attack_sim/test_bitflip.py` — Bit-flips in v2 AAD header flags, `seq`, ciphertext, GCM authentication tag, and ML-DSA-65 handshake signature.
- `tests/attack_sim/test_prompt_injection.py` — Indirect prompt-injection payloads (instruction overrides, role spoofing, delimiter breakouts, NFKC/zero-width/bidi obfuscation, control-char smuggling, oversized floods), output-guard leakage blocking, and end-to-end `--no-ai` relay tests.

### Handshake & Ratchet Benchmarks

Run the benchmark suite:

```bash
python scripts/bench_handshake.py
```

Measured on local loopback (Python 3.14.10, `cryptography 51.0.1`):

| Benchmark | Iters | Min (ms) | Mean (ms) | P50 (ms) | P95 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| v2 Hybrid Handshake (TCP) | 20 | 2.765 | 3.103 | 3.080 | 3.427 | 3.874 |
| Ratchet + Pad + AES-GCM RT | 1000 | 0.009 | 0.010 | 0.010 | 0.010 | 0.084 |
| Periodic ML-KEM-768 Rekey | 20 | 1.307 | 1.576 | 1.543 | 1.962 | 2.017 |

### Head-to-Head Relay Benchmark (Python `server.py` vs. Go `armadillo-relay`)

Run the head-to-head relay benchmark:

```bash
python scripts/bench_relay.py
```

Measured on local loopback (`1024B` payload / `1028B` framed, `500` latency samples, `5,000` 2-peer frames, `10` peers × `300` frames = `27,000` delivered frames):

| Relay Implementation | 2-Peer (frames/s) | 2-Peer (MB/s) | 10-Peer (frames/s) | 10-Peer (MB/s) | Latency Mean / P50 / P95 (ms) | RSS Steady / Peak (MB) |
|---|---:|---:|---:|---:|---:|---:|
| Python `server.py` | 919,966 | 901.91 | 457,574 | 448.59 | 0.032 / 0.029 / 0.038 | 16.27 / 16.27 |
| Go `armadillo-relay` | 167,879 | 164.58 | 1,139,732 | 1,117.37 | 0.013 / 0.010 / 0.013 | 17.61 / 17.61 |

*(Note: `server.py` reads coalesced 64 KiB socket chunks in a single `recv()` burst for 2 peers, whereas `armadillo-relay` enforces per-frame 4-byte length bounds and serialized per-peer write deadlines on every frame—delivering 2.5× higher 10-peer concurrent throughput and 2.9× lower P50 latency.)*

---

## 8. Environment Variables Reference

| Variable | Default | Purpose |
|---|---|---|
| `RELAY_HOST` | `127.0.0.1` | IP address or interface the blind TCP relay binds to. |
| `RELAY_PORT` | `5000` | Port used by the TCP relay for opaque byte transmission. |
| `STREAMLIT_PORT` | `8501` | HTTP port for the Streamlit user interface. |
| `OLLAMA_MODEL` | `llama3` | Ollama model tag invoked by the Bob responder. |
| `ARMADILLO_NO_AI` | *(unset)* | Set to `1` / `true` to enable `--no-ai` mode via environment. |
| `ARMADILLO_IDENTITY_KEY` | *(unset)* | Optional path to a persisted ML-DSA-65 identity key seed (`0600`). |
| `SEND_JITTER_MS` | *(unset)* | Optional outbound send jitter range in ms (e.g., `10,50`). |
| `LOG_LEVEL` | `INFO` | Relay logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |

---

## 9. Repository Structure

```
secure-chat/
├── .github/workflows/ci.yml        # CI running Go vet/race/build + Python ruff/pytest/interop
├── docs/                           # Architecture, threat model, dev, deployment, troubleshooting
├── pages/1_Chat_Terminal.py        # Streamlit v2 encrypted chat, safety numbers, jitter controls
├── relay-go/                       # Stdlib-only Go blind TCP relay (main.go, relay.go, build.sh)
├── scripts/
│   ├── bench_handshake.py          # v2 handshake, ratchet, padding, and rekey benchmarks
│   ├── bench_relay.py              # Head-to-head Python server.py vs. Go relay benchmark
│   ├── run_alice.sh                # Launch Streamlit operator terminal
│   ├── run_bob.sh                  # Launch headless Bob AI responder
│   ├── run_relay.sh                # Launch blind TCP relay server
│   └── run_tests.sh                # Run automated test suite
├── tests/
│   ├── attack_sim/                 # MITM, replay, bit-flip, and prompt-injection simulations
│   ├── test_bob_agent.py           # Bob responder, sandboxing, --no-ai, and CLI tests
│   ├── test_crypto_client.py       # v2 framing, ML-DSA-65, ratchet, rekey, padding, jitter tests
│   ├── test_go_relay_interop.py    # End-to-end Python v2 SecureClient <-> Go relay interop test
│   ├── test_server.py              # Relay routing, buffering, disconnect handling
│   └── test_steganography.py       # LSB image encoding and decoding roundtrips
├── Home.py                         # Streamlit landing page & experimental prototype banner
├── bob_agent.py                    # Automated responder connection supervisor & CLI
├── bob_ai.py                       # Sandboxed Bob AI endpoint & --no-ai CLI
├── crypto_client.py                # SecureClient v2 cryptographic & ratchet engine
├── server.py                       # Zero-knowledge TCP blind relay server
└── stegno code.py                  # LSB image steganography utility
```

---

## 10. License & Maintainer

- **License:** Copyright (c) 2026 Ayush Nitin Waghmare. All Rights Reserved. See [LICENSE](LICENSE).
- **Lead Architect:** Ayush Nitin Waghmare (`ayush.waghmare.bsc2025@saii.siu.edu.in`) — Symbiosis Artificial Intelligence Institute.

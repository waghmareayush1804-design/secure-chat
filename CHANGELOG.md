# Changelog

All notable changes to **Project Armadillo** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-11

### Added
- **Stdlib-Only Go Blind TCP Relay (`relay-go/`):** Implemented drop-in length-prefixed blind relay (`main.go`, `relay.go`, `go.mod`, `relay_test.go`) with concurrent goroutine-per-connection handling, per-peer write serialization, `--host`/`--port`/`--max-clients`/`--max-frame-bytes` CLI flags, pre-arrival buffering, and graceful `SIGINT`/`SIGTERM` shutdown.
- **Python ↔ Go v2 Interop Test (`tests/test_go_relay_interop.py`):** Verified end-to-end X25519 + ML-KEM-768 + ML-DSA-65 handshake, matching 60-digit safety numbers, fixed-bucket padding, and periodic ML-KEM-768 rekeying across the compiled Go relay binary.
- **Head-to-Head Relay Benchmark (`scripts/bench_relay.py`):** Added Python `server.py` vs. Go `armadillo-relay` loopback throughput (2-peer and 10-peer concurrent), one-way latency (mean/P50/P95), and RSS memory benchmark with Markdown output.
- **Cross-Platform Release Build (`relay-go/build.sh`, `Makefile`):** Added `make build-relay-release` producing stripped static binaries (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/amd64`, `darwin/arm64`) and `relay-go/dist/SHA256SUMS.txt`.
- **CI Go & Interop Verification (`.github/workflows/ci.yml`):** Added `go-relay` CI job (`go vet`, `go test -race`, release build) and provisioned Go in the Python matrix job so interop tests execute in CI.

## [0.2.0] - 2026-12-11

### Added
- **Armadillo v2 Wire Protocol (`0x02`):** 15-byte versioned header (`version`, `msg_type`, `flags`, `epoch`, `seq`) bound as AES-256-GCM AAD, with hard rejection of non-`0x02` frames (no v1 downgrade).
- **ML-DSA-65 Authentication & Peer Safety Numbers:** Signed domain-separated handshake transcripts, `0600` persisted identity key support (`ARMADILLO_IDENTITY_KEY`), peer key pinning/verifiers, and symmetric 60-digit peer safety numbers displayed in the Streamlit UI and CLI logs.
- **Symmetric + Periodic ML-KEM-768 Ratchet:** Per-message HKDF-SHA256 key ratcheting with deterministic 12-byte nonces, monotonic `seq` replay rejection, independent `send_epoch` / `recv_epoch` tracking, and initiator-driven periodic ML-KEM-768 rekeys without dropping in-flight frames.
- **Metadata Resistance:** Fixed-bucket inner-envelope padding (`256`–`65536` bytes and `64 KiB` multiples above) and optional FIFO outbound send jitter (`SEND_JITTER_MS` / `send_jitter_ms`) using `secrets.randbelow` with clean shutdown on `close()`.
- **Indirect Prompt-Injection Sandboxing & `--no-ai` Mode:** NFKC Unicode normalization, zero-width/control character stripping, 4,000-char input cap, injection heuristic screening without verbatim prompt echoing, randomized `<UNTRUSTED_PEER_DATA_...>` boundary wrapping, output guard, lazy `langchain_ollama` import, and `--no-ai` / CLI flags in `bob_ai.py` and `bob_agent.py`.
- **Offensive Security Suite & Benchmarks:** Added `tests/attack_sim/` (`test_mitm.py`, `test_replay.py`, `test_bitflip.py`, `test_prompt_injection.py`) and `scripts/bench_handshake.py`.
- **Experimental Prototype Banners & `.gitignore` Hardening:** Added experimental research prototype notices across UI/CLI entrypoints and excluded key directories/files (`keys/`, `.keys/`, `.armadillo/`, `identity_keys/`, `*.key`, `*.pem`, `*.sk`, `*.priv`) in `.gitignore`.

### Changed
- Raised minimum `cryptography` dependency to `>=51.0.1` for native `MLDSA65` support and updated CI (`.github/workflows/ci.yml`) to run `ruff check .` and `pytest -v tests/`.

## [0.1.0] - 2026-10-23

### Added
- **Hybrid Post-Quantum Key Exchange:** Combining classical X25519 (ECDH) and quantum-resistant ML-KEM-768 (NIST FIPS 203).
- **Dual-Secret HKDF Extraction:** HKDF-SHA256 derivation of 256-bit AES-GCM session keys (`pq-hybrid-v1`).
- **Authenticated Encryption:** AES-256-GCM authenticated cipher with 12-byte CSPRNG nonces and 128-bit authentication tags.
- **Untrusted Blind Relay Server:** Pure TCP socket server routing encrypted opaque byte streams between endpoints.
- **Unrouted Handshake Buffering:** Automatic queueing and delivery of initial handshake payloads when peers join asynchronously.
- **Streamlit Interactive UI:** Full cryptographic visualization dashboard, real-time message telemetry, and chat interface in `Home.py` and `pages/1_Chat_Terminal.py`.
- **Sovereign Local AI:** Local Ollama Llama-3 inference endpoint (`bob_ai.py` / `bob_agent.py`) with zero outbound telemetry and graceful offline fallback.
- **LSB Image Steganography Module:** In-memory bit-level steganography tool (`stegno code.py`).
- **Comprehensive Automated Test Suite:** 13 unit tests covering cryptography, relay networking, Bob AI responder, and steganography.
- **Production DevOps Tooling:** GitHub Actions CI, Dependabot, Makefile, pre-commit config, and complete architectural documentation.

### Fixed
- Fixed unhandled handshake race condition in `server.py` where initial public keys were dropped if Alice connected before Bob.
- Fixed `ImportError` in `bob_agent.py` caused by missing `generate_response` function in `bob_ai.py`.
- Fixed port mismatch in `bob_agent.py` (changed from hardcoded 9999 to 5000 / configurable `RELAY_PORT`).
- Fixed infinite connection retry hang in `crypto_client.py` and added configurable `max_retries` and `close()` method.
- Fixed Streamlit `st.set_page_config` execution order in `pages/1_Chat_Terminal.py`.
- Added programmatic `encode_image` and `decode_image` functions in `stegno code.py` for automated testability.
- Fixed TCP packet coalescing and fragmentation failure by implementing 4-byte big-endian length-prefixed framing and exact TCP stream reassembly (`_recv_exact`) in `crypto_client.py`.
- Fixed false tamper triggers and socket death on multi-message rapid transmissions and messages exceeding 4KB.
- Fixed fatal socket termination on network tamper detection; invalid ciphertext now triggers an alert while maintaining session connection.
- Removed unused imports (`socket` in `bob_agent.py`, `hashlib` in `tests/test_crypto_client.py`) to ensure CI linter (`ruff check .`) passes cleanly.
- Resolved Pillow 12+ `DeprecationWarning` in `stegno code.py` by introducing `_get_pixel_data()` compatibility shim.
- Expanded automated test suite from 13 to 16 tests with multi-packet rapid streaming, 64KB payload reassembly, and network tamper resilience tests.
- Replaced non-portable `file:///` machine-local links in `docs/architecture.md`, `docs/development.md`, and `docs/troubleshooting.md` with standard relative Markdown repository paths.
- Synchronized cryptography dependency constraint to `>=44.0.0` across README, requirements, and pyproject.toml to match ML-KEM-768 FIPS 203 support.


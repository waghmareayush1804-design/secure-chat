"""Automated Bob responder agent with CLI configuration and --no-ai support."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from bob_ai import build_arg_parser, generate_response
from crypto_client import EXPERIMENTAL_WARNING, SecureClient, parse_send_jitter


def connect_to_router(
    host: str = "127.0.0.1",
    port: int = 5000,
    max_retries: int = 40,
    identity_key_path: str | None = None,
    send_jitter_ms: tuple[int, int] | int | str | None = None,
    model: str | None = None,
    no_ai: bool = False,
):
    """Connect Bob's automated responder agent to the encrypted relay."""

    def _responder(decrypted_text: str) -> str:
        return generate_response(decrypted_text, model=model, no_ai=no_ai)

    for _ in range(max_retries):
        client = SecureClient(
            [],
            inbound_role="user",
            responder=_responder,
            identity_key_path=identity_key_path,
            send_jitter_ms=send_jitter_ms,
        )
        try:
            client.connect(port=port, role="Bob (Responder)", host=host, max_retries=1)
            return client
        except (ConnectionRefusedError, OSError):
            client.close()
            time.sleep(0.2)
    raise ConnectionRefusedError(f"Bob could not connect to the local router at {host}:{port}")


def main(argv: list[str] | None = None) -> None:
    """Parse CLI arguments, connect Bob's automated responder, and run until interrupted."""
    args = build_arg_parser("Project Armadillo automated Bob responder agent").parse_args(argv)
    print(f"[Bob Agent] {EXPERIMENTAL_WARNING}", flush=True)
    jitter_cfg = parse_send_jitter(os.environ.get("SEND_JITTER_MS"))
    bob_client = connect_to_router(
        host=args.host,
        port=args.port,
        identity_key_path=args.identity_key,
        send_jitter_ms=jitter_cfg,
        model=args.model,
        no_ai=args.no_ai,
    )
    print(
        f"[Bob Agent] Safety number: {bob_client.safety_number} | "
        f"send_jitter_ms={bob_client.send_jitter_ms} | no_ai={args.no_ai}",
        flush=True,
    )
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        bob_client.close()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))
    main()

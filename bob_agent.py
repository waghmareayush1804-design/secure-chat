import os
import sys
import time
from pathlib import Path

from bob_ai import generate_response
from crypto_client import EXPERIMENTAL_WARNING, SecureClient, parse_send_jitter


def connect_to_router(
    host: str = "127.0.0.1",
    port: int = 5000,
    max_retries: int = 40,
    identity_key_path: str | None = None,
    send_jitter_ms: tuple[int, int] | int | str | None = None,
):
    """Connect Bob's automated responder agent to the encrypted relay."""
    for _ in range(max_retries):
        client = SecureClient(
            [],
            inbound_role="user",
            responder=generate_response,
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


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parent))
    print(f"[Bob Agent] {EXPERIMENTAL_WARNING}", flush=True)
    target_host = os.environ.get("RELAY_HOST", "127.0.0.1")
    target_port = int(os.environ.get("RELAY_PORT", "5000"))
    identity_key_path = os.environ.get("ARMADILLO_IDENTITY_KEY")
    jitter_cfg = parse_send_jitter(os.environ.get("SEND_JITTER_MS"))
    bob_client = connect_to_router(
        host=target_host,
        port=target_port,
        identity_key_path=identity_key_path,
        send_jitter_ms=jitter_cfg,
    )
    print(
        f"[Bob Agent] Safety number: {bob_client.safety_number} | "
        f"send_jitter_ms={bob_client.send_jitter_ms}",
        flush=True,
    )
    while True:
        time.sleep(60)

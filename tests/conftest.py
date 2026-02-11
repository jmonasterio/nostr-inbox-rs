import pytest
import subprocess
import time
import os
import json
import tempfile

# Build once at module load
_built = False

def _ensure_built():
    global _built
    if not _built:
        subprocess.run(
            ["cargo", "build", "--release"],
            cwd=r"C:\github\nostr-relay",
            check=True,
        )
        _built = True

@pytest.fixture(scope="function")
def relay():
    """Start relay before each test, stop after."""
    _ensure_built()

    # Start the relay
    proc = subprocess.Popen(
        [r"C:\github\nostr-relay\target\release\nostr-inbox-rs.exe"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE,
    )
    time.sleep(1)  # Wait for startup

    yield "ws://127.0.0.1:8080"

    # Shutdown
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

    # Small delay to ensure port is released
    time.sleep(0.5)


@pytest.fixture(scope="function")
def relay_with_auth():
    """Start relay with NIP-42 authentication required."""
    _ensure_built()

    # Create temp config with authorized pubkeys
    # These are test pubkeys - tests will need to use these
    config = {
        "bind_addr": "127.0.0.1:8081",
        "database_path": "./test_auth_relay.db",
        "authorized_pubkeys": [
            "authorized_pubkey_1_placeholder",
            "authorized_pubkey_2_placeholder"
        ]
    }

    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(config, f)
        config_path = f.name

    try:
        # Start relay with config (pass config path as command-line arg)
        proc = subprocess.Popen(
            [r"C:\github\nostr-relay\target\release\nostr-inbox-rs.exe", config_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
        )
        time.sleep(1)

        yield "ws://127.0.0.1:8081"

        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

        time.sleep(0.5)
    finally:
        os.unlink(config_path)
        if os.path.exists("./test_auth_relay.db"):
            os.unlink("./test_auth_relay.db")

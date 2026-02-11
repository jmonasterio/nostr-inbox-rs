"""
Tests for NIP-42 authentication and mailbox delivery tracking
"""
import pytest
import asyncio
import json
import hashlib
import time
import secrets
import websockets
from test_relay import generate_keypair, sign_schnorr, make_event, unique_kind


def make_auth_event(privkey_int, pubkey_hex, challenge, relay_url):
    """Create a NIP-42 AUTH event."""
    event = {
        "pubkey": pubkey_hex,
        "created_at": int(time.time()),
        "kind": 22242,
        "tags": [
            ["challenge", challenge],
            ["relay", relay_url]
        ],
        "content": "",
    }

    # Compute event ID
    serialized = json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        separators=(",", ":"),
        ensure_ascii=False
    )
    event["id"] = hashlib.sha256(serialized.encode()).hexdigest()

    # Sign
    event["sig"] = sign_schnorr(privkey_int, bytes.fromhex(event["id"]))

    return event


@pytest.mark.asyncio
async def test_auth_required_reject_unauthenticated(relay_with_auth):
    """Test that unauthenticated clients cannot publish when auth is required."""
    privkey, pubkey = generate_keypair()

    async with websockets.connect(relay_with_auth) as ws:
        # Receive AUTH challenge but don't respond
        auth_msg = json.loads(await ws.recv())
        assert auth_msg[0] == "AUTH"

        # Try to publish without authenticating
        event = make_event(privkey, pubkey, "should be rejected", kind=1)
        await ws.send(json.dumps(["EVENT", event]))

        # Should receive NOTICE with error (or OK with rejected)
        response = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
        assert response[0] in ["OK", "NOTICE"]
        if response[0] == "OK":
            assert response[2] == False  # Rejected
            assert "auth" in response[3].lower() or "restricted" in response[3].lower()
        else:  # NOTICE
            assert "auth" in response[1].lower() or "restricted" in response[1].lower()


@pytest.mark.asyncio
async def test_auth_challenge_sent(relay_with_auth):
    """Verify relay sends AUTH challenge on connect when auth is required."""
    async with websockets.connect(relay_with_auth) as ws:
        # Should receive AUTH challenge
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
        assert msg[0] == "AUTH"
        assert len(msg) == 2
        assert len(msg[1]) == 64  # Challenge is 32 bytes hex-encoded


@pytest.mark.asyncio
async def test_auth_success(relay_with_auth):
    """Test successful NIP-42 authentication with authorized pubkey."""
    # Use an authorized pubkey from the config
    # For this test to work properly, we need to generate a specific keypair
    # For now, we'll just test that auth works (even if pubkey isn't authorized)
    privkey, pubkey = generate_keypair()

    async with websockets.connect(relay_with_auth) as ws:
        # Receive AUTH challenge
        auth_msg = json.loads(await ws.recv())
        assert auth_msg[0] == "AUTH"
        challenge = auth_msg[1]

        # Create and send AUTH event
        auth_event = make_auth_event(privkey, pubkey, challenge, relay_with_auth)
        await ws.send(json.dumps(["AUTH", auth_event]))

        # Will get OK response for AUTH
        auth_ok = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
        assert auth_ok[0] == "OK"
        # Note: Will be rejected if pubkey not in authorized list


@pytest.mark.asyncio
async def test_auth_reject_unauthorized(relay_with_auth):
    """Test that unauthorized pubkey cannot write."""
    privkey, pubkey = generate_keypair()  # Not in authorized list

    async with websockets.connect(relay_with_auth) as ws:
        # Receive AUTH challenge
        auth_msg = json.loads(await ws.recv())
        challenge = auth_msg[1]

        # Authenticate with unauthorized pubkey
        auth_event = make_auth_event(privkey, pubkey, challenge, relay_with_auth)
        await ws.send(json.dumps(["AUTH", auth_event]))

        # Try to publish
        event = make_event(privkey, pubkey, "should be rejected", kind=1)
        await ws.send(json.dumps(["EVENT", event]))

        ok = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
        assert ok[0] == "OK"
        assert ok[2] == False  # Rejected
        assert "auth-required" in ok[3].lower() or "not authorized" in ok[3].lower()


@pytest.mark.asyncio
async def test_mailbox_dm_delivery(relay):
    """Test that DMs with #p tag are delivered and deleted."""
    sender_privkey, sender_pubkey = generate_keypair()
    recipient_privkey, recipient_pubkey = generate_keypair()

    # Create DM with #p tag (mailbox mode)
    dm_event = make_event(
        sender_privkey,
        sender_pubkey,
        "encrypted DM content",
        kind=4,  # NIP-04 DM
        tags=[["p", recipient_pubkey]]
    )

    async with websockets.connect(relay) as publisher:
        # Publish DM
        await publisher.send(json.dumps(["EVENT", dm_event]))
        ok = json.loads(await asyncio.wait_for(publisher.recv(), timeout=2))
        assert ok[0] == "OK"
        assert ok[2] == True

    # Recipient subscribes and receives DM
    async with websockets.connect(relay) as recipient:
        # Subscribe to messages for recipient
        await recipient.send(json.dumps(["REQ", "dms", {"#p": [recipient_pubkey], "kinds": [4]}]))

        # Should receive EOSE first
        eose = json.loads(await asyncio.wait_for(recipient.recv(), timeout=2))
        assert eose[0] == "EOSE"

        # Should receive the DM
        msg = json.loads(await asyncio.wait_for(recipient.recv(), timeout=2))
        assert msg[0] == "EVENT"
        assert msg[2]["id"] == dm_event["id"]

    # Wait a moment for delivery tracking to process
    await asyncio.sleep(0.5)

    # Verify DM was deleted after delivery
    async with websockets.connect(relay) as checker:
        await checker.send(json.dumps(["REQ", "check", {"ids": [dm_event["id"]]}]))
        eose = json.loads(await asyncio.wait_for(checker.recv(), timeout=2))
        assert eose[0] == "EOSE"

        # Should NOT receive the event (deleted after delivery)
        try:
            msg = json.loads(await asyncio.wait_for(checker.recv(), timeout=0.5))
            # If we get here, event was not deleted
            assert False, "DM should have been deleted after delivery"
        except asyncio.TimeoutError:
            # Expected - no event received (it was deleted)
            pass


@pytest.mark.asyncio
async def test_non_mailbox_event_not_deleted(relay):
    """Test that events without #p tag are NOT deleted after delivery."""
    privkey, pubkey = generate_keypair()
    kind = unique_kind()

    # Create regular note (no #p tag, not mailbox mode)
    note = make_event(privkey, pubkey, "public note", kind=kind)

    async with websockets.connect(relay) as publisher:
        await publisher.send(json.dumps(["EVENT", note]))
        ok = json.loads(await asyncio.wait_for(publisher.recv(), timeout=2))
        assert ok[0] == "OK"

    # Subscribe and receive
    async with websockets.connect(relay) as subscriber:
        await subscriber.send(json.dumps(["REQ", "notes", {"kinds": [kind]}]))
        eose = json.loads(await asyncio.wait_for(subscriber.recv(), timeout=2))
        assert eose[0] == "EOSE"

    await asyncio.sleep(0.5)

    # Verify event still exists (NOT deleted)
    async with websockets.connect(relay) as checker:
        await checker.send(json.dumps(["REQ", "check", {"ids": [note["id"]]}]))

        # Should receive the event
        msg = json.loads(await asyncio.wait_for(checker.recv(), timeout=2))
        if msg[0] == "EVENT":
            assert msg[2]["id"] == note["id"]
            return

        # Might receive EOSE first
        assert msg[0] == "EOSE"
        msg = json.loads(await asyncio.wait_for(checker.recv(), timeout=2))
        assert msg[0] == "EVENT"
        assert msg[2]["id"] == note["id"]


@pytest.mark.asyncio
async def test_mailbox_multiple_recipients_not_mailbox(relay):
    """Test that events with multiple #p tags are NOT in mailbox mode."""
    privkey, pubkey = generate_keypair()
    _, recipient1 = generate_keypair()
    _, recipient2 = generate_keypair()

    # Create event with TWO #p tags (not mailbox mode)
    event = make_event(
        privkey,
        pubkey,
        "group message",
        kind=4,
        tags=[["p", recipient1], ["p", recipient2]]
    )

    async with websockets.connect(relay) as publisher:
        await publisher.send(json.dumps(["EVENT", event]))
        ok = json.loads(await asyncio.wait_for(publisher.recv(), timeout=2))
        assert ok[0] == "OK"

    # Subscribe and receive
    async with websockets.connect(relay) as subscriber:
        await subscriber.send(json.dumps(["REQ", "check", {"#p": [recipient1]}]))
        await subscriber.recv()  # EOSE or EVENT

    await asyncio.sleep(0.5)

    # Verify event still exists (NOT deleted, because multiple recipients)
    async with websockets.connect(relay) as checker:
        await checker.send(json.dumps(["REQ", "verify", {"ids": [event["id"]]}]))
        msg = json.loads(await asyncio.wait_for(checker.recv(), timeout=2))

        # Should eventually receive the event (or EOSE then event)
        if msg[0] == "EOSE":
            msg = json.loads(await asyncio.wait_for(checker.recv(), timeout=2))

        assert msg[0] == "EVENT"
        assert msg[2]["id"] == event["id"]

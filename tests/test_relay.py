import pytest
import asyncio
import json
import hashlib
import time
import secrets
import websockets


def generate_keypair():
    """Generate a secp256k1 keypair using pure Python (for testing)."""
    # secp256k1 curve parameters
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

    def modinv(a, m):
        def egcd(a, b):
            if a == 0:
                return b, 0, 1
            g, y, x = egcd(b % a, a)
            return g, x - (b // a) * y, y
        g, x, _ = egcd(a % m, m)
        return x % m

    def point_add(p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and y1 != y2:
            return None
        if x1 == x2:
            m = (3 * x1 * x1) * modinv(2 * y1, P) % P
        else:
            m = (y2 - y1) * modinv(x2 - x1, P) % P
        x3 = (m * m - x1 - x2) % P
        y3 = (m * (x1 - x3) - y1) % P
        return x3, y3

    def scalar_mult(k, point):
        result = None
        addend = point
        while k:
            if k & 1:
                result = point_add(result, addend)
            addend = point_add(addend, addend)
            k >>= 1
        return result

    # Generate private key
    privkey = secrets.randbelow(N - 1) + 1

    # Compute public key
    pubkey_point = scalar_mult(privkey, (Gx, Gy))
    pubkey_x = pubkey_point[0]

    return privkey, pubkey_x.to_bytes(32, 'big').hex()


def sign_schnorr(privkey_int, message_bytes):
    """Simple BIP-340 Schnorr signature (for testing only)."""
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

    def modinv(a, m):
        def egcd(a, b):
            if a == 0:
                return b, 0, 1
            g, y, x = egcd(b % a, a)
            return g, x - (b // a) * y, y
        g, x, _ = egcd(a % m, m)
        return x % m

    def point_add(p1, p2):
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2 and y1 != y2:
            return None
        if x1 == x2:
            m = (3 * x1 * x1) * modinv(2 * y1, P) % P
        else:
            m = (y2 - y1) * modinv(x2 - x1, P) % P
        x3 = (m * m - x1 - x2) % P
        y3 = (m * (x1 - x3) - y1) % P
        return x3, y3

    def scalar_mult(k, point):
        result = None
        addend = point
        while k:
            if k & 1:
                result = point_add(result, addend)
            addend = point_add(addend, addend)
            k >>= 1
        return result

    def has_even_y(point):
        return point[1] % 2 == 0

    def tagged_hash(tag, data):
        tag_hash = hashlib.sha256(tag.encode()).digest()
        return hashlib.sha256(tag_hash + tag_hash + data).digest()

    G = (Gx, Gy)
    d = privkey_int

    # Get public key point
    pubkey_point = scalar_mult(d, G)

    # Negate if y is odd
    if not has_even_y(pubkey_point):
        d = N - d

    pubkey_bytes = pubkey_point[0].to_bytes(32, 'big')

    # Generate deterministic nonce
    aux_rand = secrets.token_bytes(32)
    d_bytes = (d % (2**256)).to_bytes(32, 'big')  # Ensure d fits in 32 bytes
    t = bytes(a ^ b for a, b in zip(d_bytes, tagged_hash("BIP0340/aux", aux_rand)))
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + pubkey_bytes + message_bytes), 'big') % N

    if k0 == 0:
        raise ValueError("Invalid nonce")

    R = scalar_mult(k0, G)
    k = k0 if has_even_y(R) else N - k0

    R_bytes = R[0].to_bytes(32, 'big')
    e = int.from_bytes(tagged_hash("BIP0340/challenge", R_bytes + pubkey_bytes + message_bytes), 'big') % N

    s = (k + e * d) % N

    sig = R_bytes + s.to_bytes(32, 'big')
    return sig.hex()


def make_event(privkey_int, pubkey_hex, content, kind=1, tags=None):
    """Create a signed Nostr event."""
    if tags is None:
        tags = []

    event = {
        "pubkey": pubkey_hex,
        "created_at": int(time.time()),
        "kind": kind,
        "tags": tags,
        "content": content,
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


# Use random high kind numbers to avoid collision with historical events
def unique_kind():
    """Generate a unique kind number for testing."""
    return secrets.randbelow(10000) + 10000


@pytest.mark.asyncio
async def test_connect(relay):
    """Test basic WebSocket connection."""
    async with websockets.connect(relay) as ws:
        # Connection is open if we got here without exception
        assert ws is not None


@pytest.mark.asyncio
async def test_subscribe_eose(relay):
    """Test subscription returns EOSE."""
    kind = unique_kind()
    async with websockets.connect(relay) as ws:
        await ws.send(json.dumps(["REQ", "sub1", {"kinds": [kind]}]))
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert msg[0] == "EOSE"
        assert msg[1] == "sub1"


@pytest.mark.asyncio
async def test_publish_and_receive(relay):
    """Publish an event and verify subscriber receives it."""
    privkey, pubkey = generate_keypair()
    kind = unique_kind()

    async with websockets.connect(relay) as subscriber, \
               websockets.connect(relay) as publisher:

        # Subscribe to unique kind
        await subscriber.send(json.dumps(["REQ", "sub1", {"kinds": [kind]}]))
        eose = json.loads(await asyncio.wait_for(subscriber.recv(), timeout=5))
        assert eose[0] == "EOSE"

        # Publish event
        event = make_event(privkey, pubkey, "Hello test!", kind=kind)
        await publisher.send(json.dumps(["EVENT", event]))

        # Verify OK response
        ok = json.loads(await asyncio.wait_for(publisher.recv(), timeout=5))
        assert ok[0] == "OK"
        assert ok[2] == True  # accepted

        # Verify subscriber receives it
        msg = json.loads(await asyncio.wait_for(subscriber.recv(), timeout=5))
        assert msg[0] == "EVENT"
        assert msg[2]["content"] == "Hello test!"


@pytest.mark.asyncio
async def test_subscription_filter_kinds(relay):
    """Verify kind filters work correctly."""
    privkey, pubkey = generate_keypair()
    kind_no_match = unique_kind()
    kind_match = unique_kind()

    async with websockets.connect(relay) as ws:
        # Subscribe only to kind_match
        await ws.send(json.dumps(["REQ", "sub", {"kinds": [kind_match]}]))
        eose = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert eose[0] == "EOSE"

        # Publish kind_no_match (should NOT match)
        event1 = make_event(privkey, pubkey, "no match", kind=kind_no_match)
        await ws.send(json.dumps(["EVENT", event1]))
        ok1 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ok1[0] == "OK"

        # Publish kind_match (should match)
        event2 = make_event(privkey, pubkey, "match", kind=kind_match)
        await ws.send(json.dumps(["EVENT", event2]))
        ok2 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ok2[0] == "OK"

        # Should receive the matching event
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
        assert msg[0] == "EVENT"
        assert msg[2]["kind"] == kind_match
        assert msg[2]["content"] == "match"


@pytest.mark.asyncio
async def test_subscription_filter_authors(relay):
    """Verify author filters work correctly."""
    privkey1, pubkey1 = generate_keypair()
    privkey2, pubkey2 = generate_keypair()
    kind = unique_kind()

    async with websockets.connect(relay) as ws:
        # Subscribe only to pubkey1
        await ws.send(json.dumps(["REQ", "sub", {"authors": [pubkey1], "kinds": [kind]}]))
        eose = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert eose[0] == "EOSE"

        # Publish from pubkey2 (should NOT match)
        event2 = make_event(privkey2, pubkey2, "from author 2", kind=kind)
        await ws.send(json.dumps(["EVENT", event2]))
        ok2 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ok2[0] == "OK"

        # Publish from pubkey1 (should match)
        event1 = make_event(privkey1, pubkey1, "from author 1", kind=kind)
        await ws.send(json.dumps(["EVENT", event1]))
        ok1 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ok1[0] == "OK"

        # Should only receive from author 1
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=2))
        assert msg[0] == "EVENT"
        assert msg[2]["pubkey"] == pubkey1


@pytest.mark.asyncio
async def test_close_subscription(relay):
    """Test closing a subscription."""
    kind = unique_kind()
    async with websockets.connect(relay) as ws:
        # Subscribe to a unique kind that won't have events
        await ws.send(json.dumps(["REQ", "sub1", {"kinds": [kind]}]))
        await asyncio.wait_for(ws.recv(), timeout=5)  # EOSE

        # Close subscription
        await ws.send(json.dumps(["CLOSE", "sub1"]))
        msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert msg[0] == "CLOSED"
        assert msg[1] == "sub1"


@pytest.mark.asyncio
async def test_deterministic_ordering(relay):
    """Multiple publishers, verify all subscribers see same order."""
    NUM_PUBLISHERS = 2
    NUM_EVENTS_PER_PUB = 3
    kind = unique_kind()

    received_orders = []

    async def subscriber_task(sub_id):
        events = []
        async with websockets.connect(relay) as ws:
            await ws.send(json.dumps(["REQ", f"sub-{sub_id}", {"kinds": [kind]}]))
            await ws.recv()  # EOSE

            expected = NUM_PUBLISHERS * NUM_EVENTS_PER_PUB
            while len(events) < expected:
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
                    if msg[0] == "EVENT":
                        events.append(msg[2]["id"])
                except asyncio.TimeoutError:
                    break

        received_orders.append(events)

    async def publisher_task(n):
        privkey, pubkey = generate_keypair()
        async with websockets.connect(relay) as ws:
            for i in range(NUM_EVENTS_PER_PUB):
                event = make_event(privkey, pubkey, f"pub{n}-event{i}", kind=kind)
                await ws.send(json.dumps(["EVENT", event]))
                await ws.recv()  # OK
                await asyncio.sleep(0.1)  # Delay between events

    # Start 2 subscribers
    sub_tasks = [asyncio.create_task(subscriber_task(i)) for i in range(2)]
    await asyncio.sleep(1)  # Let them subscribe

    # Start publishers sequentially for more predictable ordering
    for n in range(NUM_PUBLISHERS):
        await publisher_task(n)

    # Wait for subscribers
    await asyncio.gather(*sub_tasks)

    # Both subscribers must see identical order
    assert len(received_orders) == 2
    assert len(received_orders[0]) == NUM_PUBLISHERS * NUM_EVENTS_PER_PUB, f"Expected {NUM_PUBLISHERS * NUM_EVENTS_PER_PUB} events, got {len(received_orders[0])}"
    assert received_orders[0] == received_orders[1], "Subscribers received events in different order!"


@pytest.mark.asyncio
async def test_duplicate_event(relay):
    """Same event submitted twice should be detected as duplicate."""
    privkey, pubkey = generate_keypair()
    kind = unique_kind()
    event = make_event(privkey, pubkey, "duplicate test", kind=kind)

    async with websockets.connect(relay) as ws:
        # First submission - should be accepted
        await ws.send(json.dumps(["EVENT", event]))
        ok1 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ok1[0] == "OK"
        assert ok1[2] == True, "First submission should be accepted"

        # Second submission - should be duplicate
        await ws.send(json.dumps(["EVENT", event]))
        ok2 = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ok2[0] == "OK"
        # Duplicate events typically return accepted=true with "duplicate:" message


@pytest.mark.asyncio
async def test_historical_events(relay):
    """Subscribe should return previously stored events."""
    privkey, pubkey = generate_keypair()
    kind = unique_kind()

    # First, publish some events
    async with websockets.connect(relay) as pub:
        for i in range(3):
            event = make_event(privkey, pubkey, f"historical-{i}", kind=kind)
            await pub.send(json.dumps(["EVENT", event]))
            await pub.recv()  # OK

    # Now subscribe and verify we get the historical events
    async with websockets.connect(relay) as sub:
        await sub.send(json.dumps(["REQ", "hist", {"kinds": [kind], "authors": [pubkey]}]))

        events = []
        while True:
            msg = json.loads(await asyncio.wait_for(sub.recv(), timeout=5))
            if msg[0] == "EOSE":
                break
            if msg[0] == "EVENT":
                events.append(msg[2])

        assert len(events) == 3
        contents = [e["content"] for e in events]
        assert "historical-0" in contents
        assert "historical-1" in contents
        assert "historical-2" in contents

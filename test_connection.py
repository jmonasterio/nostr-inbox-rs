"""Quick test to debug relay connection."""
import asyncio
import websockets
import json

async def test():
    print("Connecting to relay...")
    try:
        async with websockets.connect("ws://127.0.0.1:8080", open_timeout=5) as ws:
            print("Connected!")

            # Send a REQ
            await ws.send(json.dumps(["REQ", "test", {"kinds": [1]}]))
            print("Sent REQ")

            # Wait for response
            response = await asyncio.wait_for(ws.recv(), timeout=5)
            print(f"Got response: {response}")

    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}")

if __name__ == "__main__":
    asyncio.run(test())

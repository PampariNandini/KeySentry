import asyncio
import websockets


async def test_connection():

    uri = "ws://127.0.0.1:8000/ws/alerts"

    try:
        async with websockets.connect(uri) as websocket:
            print("SUCCESS: WebSocket connected!")
            print("Waiting for a security alert...")

            message = await websocket.recv()
            print("Received alert:", message)

    except Exception as error:
        print("WebSocket test failed:", error)


asyncio.run(test_connection())

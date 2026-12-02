"""A WebSocket echo server and a client, in one process over loopback TCP.

The Python half of the crate's ``examples/websocket_loopback.rs``. It needs no
network access and no certificate:

    uv run examples/websocket_loopback.py
"""

import asyncio

from soyokaze import Client, CloseCode, Error, Handler, Port, Request, Response, Server, WebSocketConnection

class Echo(Handler):
    """Echoes every WebSocket message back, and answers plain requests with 404."""

    async def on_request(self, request: Request) -> Response:
        return Response(404)

    async def accept_websocket(self, request: Request) -> bool:
        return request.path() == "/echo"

    async def on_websocket(self, websocket: WebSocketConnection, request: Request) -> None:
        # Stops at the close, or at the first failure either way, as the
        # crate's example stops at the first error.
        try:
            while (message := await websocket.read()) is not None:
                await websocket.write(message)
        except Error:
            pass

        await websocket.close(CloseCode.NORMAL, "")

async def main() -> None:
    # A port of zero lets the kernel choose one, so the example names none.
    server = Server()
    handle = await server.serve(Echo(), [Port.TCP(0)])
    address = f"127.0.0.1:{handle.port}"

    client = Client()
    websocket = await client.websocket(f"ws://{address}/echo")

    for message in ["hello", "soyokaze"]:
        await websocket.write(message)
        print(repr(await websocket.read()))

    await websocket.close(CloseCode.NORMAL, "")
    await handle.close(5)

if __name__ == "__main__":
    asyncio.run(main())

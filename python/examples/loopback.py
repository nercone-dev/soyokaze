"""A server and a client in one process, talking over loopback TCP.

The Python half of the crate's ``examples/loopback.rs``. It needs no network
access and no certificate, so it is the fastest way to see a request cross the
whole stack:

    uv run examples/loopback.py
"""

import asyncio

from soyokaze import Client, PlainTextResponse, Port, Request, Response, Server

async def greet(request: Request) -> Response:
    """Answers every request with a greeting taken from its path.

    A handler is an ordinary coroutine function: it takes the request and
    returns the response, and the server frames it in whichever version the
    connection negotiated.
    """
    name = request.path().lstrip("/") or "World"
    return PlainTextResponse(f"Hello, {name}!")

async def main() -> None:
    # A port of zero lets the kernel choose one, so the example names none.
    server = Server()
    handle = await server.serve(greet, [Port.TCP(0)])
    address = f"127.0.0.1:{handle.port}"

    client = Client()

    for path in ["/", "/soyokaze"]:
        response = await client.get(f"http://{address}{path}")
        print(f"{path} -> {response.status_code} {await response.text()}")

    await handle.close(5)

if __name__ == "__main__":
    asyncio.run(main())

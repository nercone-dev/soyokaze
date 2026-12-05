"""What a server does to every response on the way out: ``Server`` as
``ServerConfig.server_header`` says (RFC 9110 §10.2.4), and a status code it
cannot send replaced by ``500`` (RFC 9110 §15)."""

from typing import Optional

import pytest

from soyokaze import Client, PlainTextResponse, Port, Request, Response, Server, ServerConfig

async def bare(request: Request) -> Response:
    return PlainTextResponse("bare")

async def named(request: Request) -> Response:
    return PlainTextResponse("named", headers={"server": "Elsewhere"})

async def fetch(config: ServerConfig, handler: object) -> Optional[str]:
    handle = await Server(config).serve(handler, [Port.TCP(0)])
    try:
        response = await Client().get(f"http://127.0.0.1:{handle.port}/")
        assert response.status_code == 200
        assert response.headers.get("date") is not None, "Date is owed whatever is asked of Server"
        return response.headers.get("server")
    finally:
        await handle.close(None)

@pytest.mark.parametrize(("server_header", "handler", "expected"), [
    (True, bare, "Soyokaze"),
    (True, named, "Elsewhere"),
    (False, bare, None),
    (False, named, "Elsewhere"),
])
async def test_server_field(server_header: bool, handler: object, expected: Optional[str]) -> None:
    assert await fetch(ServerConfig(server_header=server_header), handler) == expected

def test_the_struct_carries_it() -> None:
    assert not ServerConfig().build().omit_server_header, "the field is named unless asked otherwise"
    assert ServerConfig(server_header=False).build().omit_server_header

@pytest.mark.parametrize("status_code", [600, 999, 42])
async def test_a_status_code_that_cannot_be_sent_goes_out_as_500(status_code: int) -> None:
    async def invalid(request: Request) -> Response:
        return PlainTextResponse("kept", status_code=status_code)

    handle = await Server().serve(invalid, [Port.TCP(0)])
    try:
        response = await Client().get(f"http://127.0.0.1:{handle.port}/")
        assert response.status_code == 500
        assert await response.text() == "kept"
    finally:
        await handle.close(None)

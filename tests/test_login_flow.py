import asyncio
import httpx
import pytest

from nuage_connect.login_flow import start, poll, checked_url
from nuage_connect.oauth import Provider, SCOPE
from nuage_connect.webdav import Config
from mcp.server.auth.provider import AuthorizationParams, TokenError
from mcp.shared.auth import OAuthClientInformationFull

ORIGIN = "https://nuage01.apps.education.fr"
CALLBACK = "https://client.example.org/callback"


def test_official_flow_and_uid():
    def handler(req):
        if req.url.path == "/index.php/login/v2":
            return httpx.Response(200, json={"login": ORIGIN + "/login/v2/flow/demo",
                "poll": {"endpoint": ORIGIN + "/login/v2/poll", "token": "fake"}})
        if req.url.path == "/login/v2/poll":
            assert req.content == b"token=fake"
            return httpx.Response(200, json={"server": ORIGIN, "loginName": "mail@example.org",
                                             "appPassword": "fake-app-password"})
        assert req.url.path == "/ocs/v2.php/cloud/user"
        return httpx.Response(200, json={"ocs": {"meta": {"statuscode": 200},
                                               "data": {"id": "uid-demo"}}})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            flow = await start(ORIGIN, {ORIGIN}, http)
            config = await poll(flow, "Documents", http)
            assert config.url == ORIGIN + "/remote.php/dav/files/uid-demo/"
            assert config.username == "mail@example.org"
            assert config.folder == "Documents"
    asyncio.run(run())


@pytest.mark.parametrize("url", ["https://evil.test/login/v2/poll",
                                 ORIGIN + "/login/v2/poll/../bad",
                                 ORIGIN + "/login/v2/poll?redirect=evil"])
def test_reject_poll_url(url):
    with pytest.raises(ValueError):
        checked_url(url, ORIGIN, ("/login/v2/poll",))


def test_oauth_isolation_rotation_and_single_use():
    async def run():
        provider = Provider("https://connect.example.org", {CALLBACK})
        info = OAuthClientInformationFull(client_id="demo", redirect_uris=[CALLBACK],
                                        token_endpoint_auth_method="none")
        await provider.register_client(info)
        params = AuthorizationParams(state="state", scopes=[SCOPE], code_challenge="a"*43,
                                     redirect_uri=CALLBACK, redirect_uri_provided_explicitly=True,
                                     resource=provider.resource)
        from urllib.parse import urlsplit, parse_qs
        async def grant(user):
            url = await provider.authorize(info, params)
            ticket = url.rsplit("/", 1)[-1]
            redirect = provider.finish(ticket, Config(ORIGIN + "/remote.php/dav/files/" + user + "/",
                                                       user, "fake", "Documents"))
            code = parse_qs(urlsplit(redirect).query)["code"][0]
            record = await provider.load_authorization_code(info, code)
            tokens = await provider.exchange_authorization_code(info, record)
            with pytest.raises(TokenError):
                await provider.exchange_authorization_code(info, record)
            return tokens
        first, second = await grant("alice"), await grant("bob")
        a = await provider.load_access_token(first.access_token)
        b = await provider.load_access_token(second.access_token)
        assert provider.config_for(a).username == "alice"
        assert provider.config_for(b).username == "bob"
        refresh = await provider.load_refresh_token(info, first.refresh_token)
        rotated = await provider.exchange_refresh_token(info, refresh, [SCOPE])
        assert await provider.load_access_token(first.access_token) is None
        assert await provider.load_refresh_token(info, first.refresh_token) is None
        assert provider.config_for(await provider.load_access_token(rotated.access_token)).username == "alice"
        assert provider.config_for(b).username == "bob"
    asyncio.run(run())


def test_browser_page_needs_valid_oauth_transaction():
    from starlette.testclient import TestClient
    from nuage_connect.remote import create_server
    mcp, _ = create_server("https://connect.example.org", {ORIGIN}, {CALLBACK})
    with TestClient(mcp.streamable_http_app(), base_url="https://connect.example.org") as browser:
        assert browser.get("/connect/unknown").status_code == 410
        assert browser.post("/connect/unknown").status_code == 410

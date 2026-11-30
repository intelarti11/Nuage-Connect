import httpx
import pytest

from nuage_connect.webdav import Config, WebDAV, segments


def config():
    return Config("https://nuage01.apps.education.fr/remote.php/dav/files/demo/",
                  "demo", "test-fictif", "Dossier test")


@pytest.mark.parametrize("path", ["../secret", "/absolute", "a/../../b", "a\\b",
                                  "a/%2e%2e", "a//b", "a?query", "a\nb"])
def test_reject_paths(path):
    with pytest.raises(ValueError):
        segments(path)


@pytest.mark.parametrize("url", [
    "http://nuage01.apps.education.fr/remote.php/dav/files/demo/",
    "https://nuage01.apps.education.fr.evil.test/remote.php/dav/files/demo/",
    "https://nuage01.apps.education.fr/remote.php/dav/files/demo/?a=b",
    "https://nuage01.apps.education.fr/remote.php/dav/files/%2e%2e/",
])
def test_reject_hosts_and_roots(url):
    with pytest.raises(ValueError):
        Config(url, "demo", "test", "Dossier")


def test_read_scoped_and_no_redirect():
    def handler(request):
        assert request.method == "GET"
        assert request.url.raw_path == b"/remote.php/dav/files/demo/Dossier%20test/a.txt"
        return httpx.Response(200, content=b"Bonjour")
    client = WebDAV(config(), httpx.MockTransport(handler))
    try:
        assert client.read_text("a.txt") == "Bonjour"
        with pytest.raises(ValueError):
            client.read_text("../a.txt")
        with pytest.raises(ValueError):
            client.read_text("a.pdf")
    finally:
        client.close()


def test_redirect_rejected():
    client = WebDAV(config(), httpx.MockTransport(
        lambda r: httpx.Response(302, headers={"Location": "https://evil.test/"})))
    try:
        with pytest.raises(ValueError, match="302"):
            client.read_text("a.txt")
    finally:
        client.close()


def test_listing_only_direct_children():
    base = "/remote.php/dav/files/demo/Dossier%20test/"
    def entry(path):
        return f"""<response><href>{path}</href><propstat>
        <prop><resourcetype/></prop><status>HTTP/1.1 200 OK</status>
        </propstat></response>"""
    xml = '<multistatus xmlns="DAV:">' + "".join(entry(p) for p in [
        base, base + "a.txt", base + "sub/b.txt",
        "/remote.php/dav/files/demo/secret.txt",
        "https://evil.test" + base + "bad.txt",
    ]) + "</multistatus>"
    def handler(request):
        assert request.method == "PROPFIND"
        assert request.headers["Depth"] == "1"
        return httpx.Response(207, content=xml.encode())
    client = WebDAV(config(), httpx.MockTransport(handler))
    try:
        assert client.list_folder() == {"items": [{"path": "a.txt", "directory": False}], "truncated": False}
    finally:
        client.close()


def test_text_size_limit():
    client = WebDAV(config(), httpx.MockTransport(
        lambda r: httpx.Response(200, content=b"a" * 200001)))
    try:
        with pytest.raises(ValueError, match="volumineuse"):
            client.read_text("a.txt")
    finally:
        client.close()

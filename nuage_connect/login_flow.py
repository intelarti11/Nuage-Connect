"""Nextcloud Login Flow v2. Ne transmet jamais le mot de passe académique."""
from dataclasses import dataclass, field
from urllib.parse import urlsplit, quote

import httpx

from .webdav import Config, segments

HEADERS = {"User-Agent": "Nuage Connect (prototype indépendant)", "OCS-APIRequest": "true"}


@dataclass(frozen=True)
class Flow:
    origin: str
    login: str = field(repr=False)
    endpoint: str = field(repr=False)
    token: str = field(repr=False)


def checked_url(url: str, origin: str, paths: tuple[str, ...]) -> str:
    u, o = urlsplit(url), urlsplit(origin)
    if (u.scheme != "https" or u.netloc != o.netloc or u.username or u.password
            or u.query or u.fragment or not any(u.path.startswith(p) for p in paths)
            or "\\" in u.path or "%" in u.path or any(p in (".", "..") for p in u.path.split("/"))):
        raise ValueError("URL Nextcloud inattendue.")
    return url


def client():
    return httpx.AsyncClient(timeout=15, follow_redirects=False, trust_env=False, headers=HEADERS)


async def start(origin: str, allowed: set[str], http: httpx.AsyncClient) -> Flow:
    if origin not in allowed:
        raise ValueError("Instance non autorisée.")
    # Config applique aussi la règle d'hôte HTTPS déjà utilisée par WebDAV.
    Config(origin + "/remote.php/dav/files/demo/", "demo", "demo", "demo")
    r = await http.post(origin + "/index.php/login/v2")
    if r.status_code != 200:
        raise ValueError("Login Flow indisponible sur cette instance.")
    data = r.json()
    login = checked_url(data["login"], origin, ("/login/v2/flow/", "/index.php/login/v2/flow/"))
    endpoint = checked_url(data["poll"]["endpoint"], origin, ("/login/v2/poll", "/index.php/login/v2/poll"))
    if urlsplit(endpoint).path not in ("/login/v2/poll", "/index.php/login/v2/poll"):
        raise ValueError("Point de vérification inattendu.")
    token = data["poll"]["token"]
    if not isinstance(token, str) or not 1 <= len(token) <= 1024:
        raise ValueError("Jeton invalide.")
    return Flow(origin, login, endpoint, token)


async def poll(flow: Flow, folder: str, http: httpx.AsyncClient) -> Config | None:
    if not segments(folder):
        raise ValueError("Dossier dédié obligatoire.")
    r = await http.post(flow.endpoint, data={"token": flow.token})
    if r.status_code == 404:
        return None
    if r.status_code != 200:
        raise ValueError("Autorisation Nextcloud impossible.")
    data = r.json()
    if data["server"].rstrip("/") != flow.origin:
        raise ValueError("Le serveur retourné ne correspond pas à l'instance.")
    username, password = data["loginName"], data["appPassword"]
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        raise ValueError("Identifiants Nextcloud invalides.")
    # Le login (par exemple courriel) peut différer de l'identifiant WebDAV.
    try:
        user = await http.get(flow.origin + "/ocs/v2.php/cloud/user",
                              params={"format": "json"}, auth=(username, password))
        if user.status_code != 200:
            raise ValueError("Identifiant WebDAV indisponible.")
        ocs = user.json()["ocs"]
        if str(ocs["meta"]["statuscode"]) not in ("100", "200"):
            raise ValueError("Identifiant WebDAV indisponible.")
        uid = ocs["data"]["id"]
        if not isinstance(uid, str) or len(segments(uid)) != 1:
            raise ValueError("Identifiant WebDAV invalide.")
        return Config(flow.origin + "/remote.php/dav/files/" + quote(uid, safe="") + "/",
                      username, password, folder)
    except Exception:
        await revoke(flow.origin, username, password, http)
        raise ValueError("Impossible de déterminer la racine WebDAV.") from None


async def revoke(origin: str, username: str, password: str, http: httpx.AsyncClient) -> bool:
    """Révocation distante de l'app password ; échec possible, à signaler."""
    try:
        r = await http.delete(origin + "/ocs/v2.php/core/apppassword",
                              params={"format": "json"}, auth=(username, password))
        return r.status_code == 200 and str(r.json()["ocs"]["meta"]["statuscode"]) in ("100", "200")
    except Exception:
        return False

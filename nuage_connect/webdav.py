"""Client WebDAV borné, sans opérations d'écriture."""
import os
import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlsplit

import httpx
from defusedxml import ElementTree as ET

DAV = "{DAV:}"
MAX_XML = 2_000_000
MAX_TEXT = 200_000
MAX_ITEMS = 200
MAX_FOLDERS = 30
TEXT_TYPES = (".txt", ".md", ".csv", ".json")


def segments(path: str) -> list[str]:
    if path == "":
        return []
    parts = path.split("/")
    if any(p in ("", ".", "..") or any(c in p for c in "\\%?#") or
           any(ord(c) < 32 or ord(c) == 127 for c in p) for p in parts):
        raise ValueError("Chemin relatif non autorisé.")
    return parts


def encoded(path: str) -> str:
    return "/".join(quote(p, safe="") for p in segments(path))


@dataclass(frozen=True)
class Config:
    url: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    folder: str

    def __post_init__(self):
        u = urlsplit(self.url)
        if (u.scheme != "https" or not re.fullmatch(
                r"nuage[a-z0-9-]*\.apps\.education\.fr", u.hostname or "")
                or u.username or u.password or u.port not in (None, 443)
                or u.query or u.fragment or not re.fullmatch(
                    r"/remote\.php/dav/files/[^/]+/?", u.path)):
            raise ValueError("Adresse WebDAV Nuage HTTPS non autorisée.")
        user_part = unquote(u.path.rstrip("/").split("/")[-1])
        if len(segments(user_part)) != 1:
            raise ValueError("Racine WebDAV non autorisée.")
        if not self.username or not self.password or not segments(self.folder):
            raise ValueError("Identifiants et dossier dédié obligatoires.")

    @classmethod
    def from_env(cls):
        return cls(*(os.environ.get(key, "") for key in (
            "NUAGE_WEBDAV_URL", "NUAGE_USERNAME", "NUAGE_APP_PASSWORD", "NUAGE_FOLDER")))


class WebDAV:
    def __init__(self, config: Config, transport=None):
        self.root = config.url.rstrip("/") + "/" + encoded(config.folder) + "/"
        self.client = httpx.Client(auth=(config.username, config.password),
                                   timeout=20, follow_redirects=False,
                                   trust_env=False, transport=transport)

    def close(self):
        self.client.close()

    def url(self, path="", directory=False):
        suffix = encoded(path)
        return self.root + suffix + ("/" if suffix and directory else "")

    def request(self, method, url, limit, **kwargs):
        try:
            with self.client.stream(method, url, **kwargs) as r:
                if r.status_code not in (200, 207):
                    raise ValueError(f"Nuage a renvoyé HTTP {r.status_code}.")
                data = bytearray()
                for chunk in r.iter_bytes(chunk_size=8192):
                    data.extend(chunk)
                    if len(data) > limit:
                        raise ValueError("Réponse trop volumineuse.")
                return bytes(data)
        except httpx.HTTPError:
            raise ValueError("Connexion à Nuage impossible.") from None

    def list_folder(self, folder=""):
        url = self.url(folder, directory=True)
        xml = self.request(
            "PROPFIND", url, MAX_XML,
            headers={"Depth": "1", "Content-Type": "application/xml"},
            content=b'<propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/></prop></propfind>')
        root = ET.fromstring(xml)
        base = unquote(urlsplit(url).path).rstrip("/") + "/"
        result = []
        for response in root.findall(DAV + "response"):
            href = response.findtext(DAV + "href", "")
            u = urlsplit(href)
            if u.query or u.fragment or (u.netloc and u.netloc != urlsplit(url).netloc):
                continue
            target = unquote(u.path).rstrip("/")
            if not target.startswith(base):
                continue
            name = target[len(base):]
            try:
                if len(segments(name)) != 1:
                    continue
            except ValueError:
                continue
            prop = None
            for ps in response.findall(DAV + "propstat"):
                status = ps.findtext(DAV + "status", "").split()
                if len(status) > 1 and status[1] == "200":
                    prop = ps.find(DAV + "prop")
                    if prop is not None:
                        break
            if prop is None:
                continue
            directory = prop.find(DAV + "resourcetype/" + DAV + "collection") is not None
            relative = f"{folder}/{name}" if folder else name
            result.append({"path": relative, "directory": directory})
            if len(result) > MAX_ITEMS:
                break
        return {"items": result[:MAX_ITEMS], "truncated": len(result) > MAX_ITEMS}

    def search(self, query):
        if not query.strip() or len(query) > 200:
            raise ValueError("Recherche vide ou trop longue.")
        pending = [""]
        matches = []
        visited = set()
        truncated = False
        while pending and len(visited) < MAX_FOLDERS:
            folder = pending.pop(0)
            if folder in visited:
                continue
            visited.add(folder)
            listing = self.list_folder(folder)
            truncated |= listing["truncated"]
            for item in listing["items"]:
                if query.casefold() in item["path"].rsplit("/", 1)[-1].casefold():
                    matches.append(item)
                if item["directory"]:
                    pending.append(item["path"])
                if len(matches) >= MAX_ITEMS:
                    return {"items": matches, "truncated": True}
        return {"items": matches, "truncated": truncated or bool(pending)}

    def read_text(self, path):
        if not path.lower().endswith(TEXT_TYPES):
            raise ValueError("Format texte non pris en charge.")
        data = self.request("GET", self.url(path), MAX_TEXT)
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("Le fichier n'est pas un texte UTF-8.") from None

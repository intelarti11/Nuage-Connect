"""Fournisseur OAuth MCP expérimental, mono-processus, sans stockage disque."""
import hashlib
import json
import re
import secrets
import time
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
    RefreshToken, RegistrationError, TokenError, construct_redirect_uri,
)
from mcp.shared.auth import OAuthToken

from .login_flow import Flow, client, revoke
from .webdav import Config

SCOPE = "nuage.read"
MAX_PENDING = 100
MAX_CLIENTS = 500
MAX_SESSIONS = 100
SESSION_TTL = 8 * 3600


def random_token():
    return secrets.token_urlsafe(32)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass
class Pending:
    client_id: str
    params: AuthorizationParams
    expires: float
    csrf: str = ""
    folder: str = ""
    flow: Flow | None = None
    busy: bool = False


@dataclass
class Account:
    encrypted: bytes
    expires: float


class Code(AuthorizationCode):
    family: str


class Access(AccessToken):
    family: str


class Refresh(RefreshToken):
    family: str


class Provider:
    def __init__(self, issuer: str, callbacks: set[str]):
        self.issuer = issuer.rstrip("/")
        self.resource = self.issuer + "/mcp"
        self.callbacks = callbacks
        self.clients = {}
        self.pending = {}
        self.accounts = {}
        self.codes = {}
        self.access = {}
        self.refresh = {}
        self.cipher = Fernet(Fernet.generate_key())

    def prune(self):
        now = time.time()
        for key, p in list(self.pending.items()):
            if p.expires < now and not p.busy:
                self.pending.pop(key, None)
        for key, a in list(self.accounts.items()):
            if a.expires < now:
                self.drop(key)
        for mapping in (self.codes, self.access, self.refresh):
            for key, t in list(mapping.items()):
                if t.expires_at is not None and t.expires_at < now:
                    mapping.pop(key, None)

    def drop(self, family):
        account = self.accounts.pop(family, None)
        for mapping in (self.codes, self.access, self.refresh):
            for key, value in list(mapping.items()):
                if value.family == family:
                    mapping.pop(key, None)
        return account

    def decrypt(self, account):
        return Config(**json.loads(self.cipher.decrypt(account.encrypted)))

    async def get_client(self, client_id):
        return self.clients.get(client_id)

    async def register_client(self, info):
        if (not info.redirect_uris or
                any(str(u) not in self.callbacks for u in info.redirect_uris)):
            raise RegistrationError("invalid_redirect_uri", "URI non autorisée par le pilote.")
        if info.token_endpoint_auth_method != "none":
            raise RegistrationError("invalid_client_metadata", "Client public PKCE uniquement.")
        if len(self.clients) >= MAX_CLIENTS:
            raise RegistrationError("invalid_client_metadata", "Capacité du pilote atteinte.")
        self.clients[info.client_id] = info

    async def authorize(self, client_info, params):
        self.prune()
        if params.resource not in (None, self.resource):
            raise AuthorizeError("invalid_request", "Ressource MCP inconnue.")
        if str(params.redirect_uri) not in self.callbacks:
            raise AuthorizeError("invalid_request", "URI non autorisée.")
        if set(params.scopes or []) != {SCOPE}:
            raise AuthorizeError("invalid_scope", "Seule nuage.read est autorisée.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "PKCE S256 obligatoire.")
        if len(self.pending) >= MAX_PENDING or len(self.accounts) >= MAX_SESSIONS:
            raise AuthorizeError("temporarily_unavailable", "Capacité du pilote atteinte.")
        ticket = random_token()
        self.pending[ticket] = Pending(client_info.client_id, params, time.time() + 600)
        return self.issuer + "/connect/" + ticket

    def finish(self, ticket, config):
        pending = self.pending.get(ticket)
        if not pending or pending.expires < time.time() or len(self.accounts) >= MAX_SESSIONS:
            raise ValueError("Demande expirée ou capacité atteinte.")
        family, code = random_token(), random_token()
        encrypted = self.cipher.encrypt(json.dumps(asdict(config)).encode())
        self.accounts[family] = Account(encrypted, time.time() + SESSION_TTL)
        self.codes[digest(code)] = Code(
            code=code, client_id=pending.client_id, scopes=[SCOPE],
            expires_at=time.time() + 60, code_challenge=pending.params.code_challenge,
            redirect_uri=pending.params.redirect_uri,
            redirect_uri_provided_explicitly=pending.params.redirect_uri_provided_explicitly,
            resource=self.resource, family=family)
        self.pending.pop(ticket, None)
        return construct_redirect_uri(str(pending.params.redirect_uri),
                                      code=code, state=pending.params.state)

    async def load_authorization_code(self, info, code):
        self.prune()
        record = self.codes.get(digest(code))
        return record if record and record.client_id == info.client_id else None

    def issue(self, family, client_id, scopes):
        account = self.accounts.get(family)
        if not account or account.expires <= time.time():
            raise TokenError("invalid_grant", "Session expirée.")
        token, refresh = random_token(), random_token()
        expires = min(int(account.expires), int(time.time()) + 900)
        self.access[digest(token)] = Access(token=token, client_id=client_id, scopes=scopes,
                                           expires_at=expires, resource=self.resource, family=family)
        self.refresh[digest(refresh)] = Refresh(token=refresh, client_id=client_id, scopes=scopes,
                                               expires_at=int(account.expires), family=family)
        return OAuthToken(access_token=token, refresh_token=refresh, token_type="Bearer",
                          expires_in=max(1, expires - int(time.time())), scope=" ".join(scopes))

    async def exchange_authorization_code(self, info, code):
        record = await self.load_authorization_code(info, code.code)
        if record is None:
            raise TokenError("invalid_grant", "Code déjà utilisé ou expiré.")
        self.codes.pop(digest(code.code), None)
        return self.issue(record.family, info.client_id, record.scopes)

    async def load_refresh_token(self, info, token):
        self.prune()
        record = self.refresh.get(digest(token))
        return record if record and record.client_id == info.client_id else None

    async def exchange_refresh_token(self, info, token, scopes):
        record = await self.load_refresh_token(info, token.token)
        if not record or set(scopes) != {SCOPE}:
            raise TokenError("invalid_grant", "Renouvellement refusé.")
        # Rotation : invalide tous les jetons précédents de cette autorisation.
        for mapping in (self.access, self.refresh):
            for key, old in list(mapping.items()):
                if old.family == record.family:
                    mapping.pop(key, None)
        return self.issue(record.family, info.client_id, scopes)

    async def load_access_token(self, token):
        self.prune()
        return self.access.get(digest(token))

    def config_for(self, token):
        # Le contexte MCP contient l'objet Access vérifié, jamais un ID fourni par un outil.
        self.prune()
        if not isinstance(token, Access) or self.access.get(digest(token.token)) != token:
            raise ValueError("Connexion Nuage requise.")
        account = self.accounts.get(token.family)
        if account is None:
            raise ValueError("Connexion Nuage expirée.")
        return self.decrypt(account)

    async def revoke_token(self, token):
        account = self.drop(token.family)
        if account:
            config = self.decrypt(account)
            origin = urlsplit(config.url)
            async with client() as http:
                await revoke(origin.scheme + "://" + origin.netloc, config.username, config.password, http)
        # Même en cas d'échec distant les jetons du connecteur sont invalidés.

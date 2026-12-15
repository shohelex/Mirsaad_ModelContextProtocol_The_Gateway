from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

DEFAULT_AUDIENCE = "mcp-gateway"
DEFAULT_ISSUER = "mcp-issuer"
MAX_TOKEN_CHARS = 4096
MAX_NAME_CHARS = 128
_B64 = re.compile(r"^[A-Za-z0-9_-]*$")
_JTI = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_RUN = re.compile(r"[A-Za-z0-9_.-]{40,}")


class CredReason:
    MISSING = "credential_missing"
    MALFORMED = "credential_malformed"
    TOO_LONG = "credential_too_long"
    ALGORITHM = "credential_algorithm_refused"
    SIGNATURE = "credential_signature_invalid"
    ISSUER = "credential_issuer_mismatch"
    AUDIENCE = "credential_audience_mismatch"
    EXPIRED = "credential_expired"
    NOT_YET_VALID = "credential_not_yet_valid"
    LIFETIME = "credential_lifetime_too_long"
    ID_MISSING = "credential_id_missing"
    REVOKED = "credential_revoked"
    REUSED = "credential_reused"
    NOT_CONFIGURED = "front_door_not_configured"
    CHAIN_BOUND = "chain_already_bound"


class CredentialRefused(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class VerifiedCredential:
    user_id: str
    tenant: str
    roles: tuple
    jti: str
    issuer: str
    audience: str
    issued_at: float
    expires_at: float


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str) or not _B64.match(text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(key: bytes, signing_input: bytes) -> bytes:
    return hmac.new(key, signing_input, hashlib.sha256).digest()


def _as_key(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        key = bytes(value)
    else:
        key = bytes.fromhex(str(value).strip())
    if len(key) < 16:
        raise ValueError("a credential key must be at least 16 bytes")
    return key


class CredentialIssuer:
    def __init__(self, key: Any = None, issuer: str = DEFAULT_ISSUER, clock: Callable[[], float] = time.time):
        self._key = _as_key(key) if key is not None else os.urandom(32)
        self.issuer = issuer
        self._clock = clock
        self._revoked: set = set()
        self._lock = threading.Lock()

    @property
    def key(self) -> bytes:
        return self._key

    def issue(self, user_id: str, *, tenant: str = "default", roles: Iterable[str] = (),
              audience: str = DEFAULT_AUDIENCE, ttl_s: float = 900.0, jti: Optional[str] = None,
              now: Optional[float] = None, issuer: Optional[str] = None) -> str:
        now = self._clock() if now is None else now
        claims = {"iss": issuer if issuer is not None else self.issuer, "sub": user_id, "tenant": tenant,
                  "roles": list(roles), "aud": audience, "iat": int(now), "exp": int(now + ttl_s),
                  "jti": jti if jti is not None else _b64e(os.urandom(18))}
        return self.sign_claims(claims)

    def sign_claims(self, claims: dict, header: Optional[dict] = None, key: Optional[bytes] = None) -> str:
        header = header if header is not None else {"alg": "HS256", "typ": "JWT"}
        signing_input = (_b64e(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")) + "." +
                         _b64e(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")))
        sig = _mac(key if key is not None else self._key, signing_input.encode("ascii"))
        return signing_input + "." + _b64e(sig)

    def revoke(self, jti: str) -> None:
        with self._lock:
            self._revoked.add(jti)

    def is_revoked(self, jti: str) -> bool:
        with self._lock:
            return jti in self._revoked

    def verifier(self, audience: str = DEFAULT_AUDIENCE, **kw) -> "CredentialVerifier":
        return CredentialVerifier(self._key, audience=audience, issuer=self.issuer,
                                  clock=self._clock, revoked=self.is_revoked, **kw)


class CredentialVerifier:
    def __init__(self, key: Any, audience: str = DEFAULT_AUDIENCE, issuer: str = DEFAULT_ISSUER, *,
                 clock: Callable[[], float] = time.time, leeway_s: float = 5.0,
                 max_lifetime_s: float = 86400.0, revoked: Any = None,
                 single_use: bool = False, max_remembered: int = 100000):
        self._key = _as_key(key)
        self.audience = audience
        self.issuer = issuer
        self._clock = clock
        self.leeway_s = leeway_s
        self.max_lifetime_s = max_lifetime_s
        self._revoked = revoked
        self.single_use = single_use
        self._seen: collections.OrderedDict = collections.OrderedDict()
        self._max_seen = max_remembered
        self._lock = threading.Lock()

    def is_revoked(self, jti: str) -> bool:
        r = self._revoked
        if r is None:
            return False
        return bool(r(jti)) if callable(r) else jti in r

    def verify(self, token: Any) -> VerifiedCredential:
        if not isinstance(token, str) or not token:
            raise CredentialRefused(CredReason.MISSING)
        if len(token) > MAX_TOKEN_CHARS:
            raise CredentialRefused(CredReason.TOO_LONG)
        parts = token.split(".")
        if len(parts) != 3:
            raise CredentialRefused(CredReason.MALFORMED)
        try:
            header = json.loads(_b64d(parts[0]).decode("utf-8"))
            sig = _b64d(parts[2])
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise CredentialRefused(CredReason.MALFORMED)
        if not isinstance(header, dict):
            raise CredentialRefused(CredReason.MALFORMED)
        if header.get("alg") != "HS256":
            raise CredentialRefused(CredReason.ALGORITHM)
        expected = _mac(self._key, (parts[0] + "." + parts[1]).encode("ascii"))
        if not hmac.compare_digest(sig, expected):
            raise CredentialRefused(CredReason.SIGNATURE)
        try:
            claims = json.loads(_b64d(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise CredentialRefused(CredReason.MALFORMED)
        if not isinstance(claims, dict):
            raise CredentialRefused(CredReason.MALFORMED)

        if claims.get("iss") != self.issuer:
            raise CredentialRefused(CredReason.ISSUER)
        aud = claims.get("aud")
        if not (aud == self.audience or (isinstance(aud, list) and self.audience in aud)):
            raise CredentialRefused(CredReason.AUDIENCE)

        sub, tenant, roles = claims.get("sub"), claims.get("tenant", "default"), claims.get("roles", [])
        if not (isinstance(sub, str) and 0 < len(sub) <= MAX_NAME_CHARS and
                isinstance(tenant, str) and 0 < len(tenant) <= MAX_NAME_CHARS and
                isinstance(roles, list) and len(roles) <= 64 and all(isinstance(r, str) and len(r) <= 64 for r in roles)):
            raise CredentialRefused(CredReason.MALFORMED)
        iat, exp = claims.get("iat"), claims.get("exp")
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (iat, exp)):
            raise CredentialRefused(CredReason.MALFORMED)
        try:
            if not (math.isfinite(float(iat)) and math.isfinite(float(exp))):
                raise CredentialRefused(CredReason.MALFORMED)
        except OverflowError:
            raise CredentialRefused(CredReason.MALFORMED)
        now = self._clock()
        if now > exp + self.leeway_s:
            raise CredentialRefused(CredReason.EXPIRED)
        if iat > now + self.leeway_s:
            raise CredentialRefused(CredReason.NOT_YET_VALID)
        if exp - iat > self.max_lifetime_s:
            raise CredentialRefused(CredReason.LIFETIME)
        jti = claims.get("jti")
        if not (isinstance(jti, str) and _JTI.match(jti)):
            raise CredentialRefused(CredReason.ID_MISSING)
        if self.is_revoked(jti):
            raise CredentialRefused(CredReason.REVOKED)
        if self.single_use:
            with self._lock:
                while self._seen and (len(self._seen) >= self._max_seen or
                                      next(iter(self._seen.values())) + self.leeway_s < now):
                    self._seen.popitem(last=False)
                if jti in self._seen:
                    raise CredentialRefused(CredReason.REUSED)
                self._seen[jti] = float(exp)
        return VerifiedCredential(user_id=sub, tenant=tenant, roles=tuple(roles), jti=jti, issuer=self.issuer,
                                  audience=self.audience, issued_at=float(iat), expires_at=float(exp))

    def recheck(self, cred: VerifiedCredential) -> Optional[str]:
        if self._clock() > cred.expires_at + self.leeway_s:
            return CredReason.EXPIRED
        if self.is_revoked(cred.jti):
            return CredReason.REVOKED
        return None

    def find_in(self, obj: Any) -> bool:
        try:
            text = obj if isinstance(obj, str) else json.dumps(obj, default=str)
        except (TypeError, ValueError, RecursionError):
            return True
        for run in _RUN.findall(text):
            parts = run.split(".")
            for i in range(len(parts) - 2):
                if not parts[i].startswith("eyJ"):
                    continue
                try:
                    if hmac.compare_digest(_b64d(parts[i + 2]),
                                           _mac(self._key, (parts[i] + "." + parts[i + 1]).encode("ascii"))):
                        return True
                except ValueError:
                    continue
        return False

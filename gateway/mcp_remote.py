from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import hmac
import http.client
import io
import json
import logging
import math
import os
import re
import secrets
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
import zlib
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

logger = logging.getLogger("mcp.remote")

DEFAULT_TIMEOUT_S = 30.0
MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
IDLE_TIMEOUT_S = 60.0
MAX_TOKEN_CHARS = 262144
MAX_SCOPE_PAIRS = 512
MAX_BUDGET = 10 ** 6

AUTH_TOKEN = os.environ.get("MCP_HOST_TOKEN", "")
AUTH_HEADER = "X-MCP-Auth"
PRESENTER_HEADER = "X-MCP-Presenter"


def ensure_host_secret() -> str:
    global AUTH_TOKEN
    if not AUTH_TOKEN:
        AUTH_TOKEN = secrets.token_hex(16)
        os.environ["MCP_HOST_TOKEN"] = AUTH_TOKEN
        logger.info("no MCP_HOST_TOKEN set; generated a random host secret for this run")
    return AUTH_TOKEN


def _same_secret(presented: Optional[str], expected: str) -> bool:
    if presented is None:
        return False
    return hmac.compare_digest(presented.encode("utf-8", "replace"),
                               expected.encode("utf-8", "replace"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _read_limited(resp, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"reply is larger than {limit} bytes")
    return raw


def _post_json(url: str, payload: dict, timeout: float = DEFAULT_TIMEOUT_S,
               headers: Optional[dict] = None, sign=None,
               use_shared_secret: bool = True, on_reply=None, tls=None,
               expect_name: Optional[str] = None) -> dict:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if AUTH_TOKEN and use_shared_secret:
        hdrs[AUTH_HEADER] = AUTH_TOKEN
    if url.startswith("https://"):
        return _tls_exchange("POST", url, data, hdrs, headers, sign, on_reply, timeout, tls, expect_name)
    if sign is not None:
        hdrs.update(sign(data))
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    with _OPENER.open(req, timeout=timeout) as resp:
        body = json.loads(_read_limited(resp).decode("utf-8"))
        reply_headers = resp.headers
    if on_reply is not None:
        on_reply(hdrs, data, reply_headers, body)
    return body


GATEWAY_NAME = "gateway"


@dataclass(frozen=True)
class TlsConfig:
    ca_file: str
    cert_file: str
    key_file: str

    def server_context(self) -> ssl.SSLContext:
        return _tls_context("server", self.ca_file, self.cert_file, self.key_file)

    def client_context(self) -> ssl.SSLContext:
        return _tls_context("client", self.ca_file, self.cert_file, self.key_file)

    @property
    def cert_fingerprint(self) -> str:
        return _own_cert_fingerprint(self.cert_file)


_TLS_CTX_CACHE: dict = {}
_TLS_CTX_LOCK = threading.Lock()


def _tls_context(kind: str, ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    key = (kind, ca_file, cert_file, key_file)
    with _TLS_CTX_LOCK:
        ctx = _TLS_CTX_CACHE.get(key)
        if ctx is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if kind == "server" else ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert_file, key_file)
            ctx.load_verify_locations(ca_file)
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = False
            _TLS_CTX_CACHE[key] = ctx
        return ctx


_FP_CACHE: dict = {}


def _own_cert_fingerprint(cert_file: str) -> str:
    fp = _FP_CACHE.get(cert_file)
    if fp is None:
        with open(cert_file, "r", encoding="ascii") as fh:
            text = fh.read()
        m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
        if not m:
            raise ValueError(f"no certificate in {cert_file}")
        fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest()
        _FP_CACHE[cert_file] = fp
    return fp


def peer_names_of(sslsock) -> frozenset:
    try:
        cert = sslsock.getpeercert() or {}
    except (ValueError, ssl.SSLError):
        return frozenset()
    names = set()
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                names.add(value)
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "DNS":
            names.add(value)
    return frozenset(names)


def channel_id(client_fp: str, server_fp: str) -> str:
    return f"{client_fp}:{server_fp}"


def _tls_exchange(method: str, url: str, data: Optional[bytes], hdrs: dict, headers: Optional[dict],
                  sign, on_reply, timeout: float, tls: Optional[TlsConfig],
                  expect_name: Optional[str]) -> dict:
    if tls is None:
        raise urllib.error.URLError("https address but no TLS configuration")
    u = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout,
                                       context=tls.client_context())
    try:
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True)
            if expect_name is not None and expect_name not in peer_names_of(conn.sock):
                raise ssl.SSLError(f"the certificate of {u.hostname}:{u.port} does not name {expect_name!r}")
            channel = channel_id(tls.cert_fingerprint, hashlib.sha256(der).hexdigest())
            if sign is not None:
                hdrs.update(sign(data, channel) if getattr(sign, "channel_aware", False) else sign(data))
            if headers:
                hdrs.update(headers)
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = _read_limited(resp)
            reply_headers = resp.msg
            status = resp.status
        except (ssl.SSLError, OSError, http.client.HTTPException) as e:
            raise urllib.error.URLError(e) from e
        if status >= 400:
            raise urllib.error.HTTPError(url, status, resp.reason, reply_headers, io.BytesIO(raw))
        body = json.loads(raw.decode("utf-8"))
        if on_reply is not None:
            on_reply(hdrs, data, reply_headers, body)
        return body
    finally:
        conn.close()


HOST_HEADER = "X-MCP-Host"
RESULT_HEADER = "X-MCP-Result-Proof"
CHANNEL_HEADER = "X-MCP-Channel"
PROOF_VERSION = "v2"
PROOF_SKEW_S = 60.0
MAX_NONCES = 200_000
MAX_NONCES_PER_KEY = 100_000
MAX_NONCES_TOTAL = 400_000
MAX_NONCE_KEYS = 1024
NONCE_BUCKET_S = 5.0
MAX_HOST_ID_CHARS = 128
_PURPOSES = ("delegate", "grant", "call", "reseed", "result", "reply")


def _canon_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def request_digest(payload: Any) -> str:
    return hashlib.sha256(_canon_json(json.loads(json.dumps(payload)))).hexdigest()


def derive_host_key(master: bytes, host_id: str) -> bytes:
    return hmac.new(master, b"mcp-v2/host-key/" + host_id.encode("utf-8", "replace"),
                    hashlib.sha256).digest()


def _proof_mac(key: bytes, purpose: str, identity: str, ts_ms: int, nonce: str,
               digest_hex: str) -> bytes:
    msg = f"mcp-v2/{purpose}\n{identity}\n{ts_ms}\n{nonce}\n{digest_hex}".encode("utf-8", "replace")
    return hmac.new(key, msg, hashlib.sha256).digest()


def make_proof(key: bytes, purpose: str, identity: str, digest_hex: str, *,
               ts_ms: Optional[int] = None, nonce: Optional[str] = None) -> str:
    ts_ms = int(time.time() * 1000) if ts_ms is None else int(ts_ms)
    nonce = nonce if nonce is not None else _b64e(os.urandom(12))
    mac = _proof_mac(key, purpose, identity, ts_ms, nonce, digest_hex)
    return f"{PROOF_VERSION}.{ts_ms}.{nonce}.{_b64e(mac)}"


def parse_proof(text: Any) -> tuple:
    if not isinstance(text, str) or len(text) > 512:
        raise ValueError("bad proof")
    parts = text.split(".")
    if len(parts) != 4 or parts[0] != PROOF_VERSION:
        raise ValueError("bad proof shape")
    if not (parts[1].isdigit() and 0 < len(parts[1]) <= 16):
        raise ValueError("bad time stamp")
    if not (_B64.match(parts[2]) and 8 <= len(parts[2]) <= 64):
        raise ValueError("bad one-time number")
    mac = _b64d(parts[3])
    if len(mac) != 32:
        raise ValueError("bad mac")
    return int(parts[1]), parts[2], mac


STORE_MAGIC = "MCPNONCE1"
STORE_FSYNC_MODES = ("always", "interval", "never")
STORE_FSYNC_INTERVAL_S = 0.1
STORE_COMPACT_BYTES = 32 * 1024 * 1024
STORE_HEARTBEAT_EVERY_S = 1.0
QUIET_MARGIN_S = 5.0


@dataclass
class StoreStart:
    state: str
    loaded: int = 0
    expired: int = 0
    quiet_until: float = 0.0
    note: str = ""


class NonceStore:
    def __init__(self, directory, name: str = "nonces", *, keep_s: float = 2 * PROOF_SKEW_S,
                 fsync: str = "interval", fsync_interval_s: float = STORE_FSYNC_INTERVAL_S,
                 compact_bytes: int = STORE_COMPACT_BYTES, clock=time.time):
        if fsync not in STORE_FSYNC_MODES:
            raise ValueError(f"fsync must be one of {STORE_FSYNC_MODES}")
        self.directory = os.fspath(directory)
        self.path = os.path.join(self.directory, f"{name}.log")
        self.alive_path = os.path.join(self.directory, f"{name}.alive")
        self.keep_s = keep_s
        self.fsync = fsync
        self._interval = fsync_interval_s
        self._base_compact = compact_bytes
        self._compact_at = compact_bytes
        self._clock = clock
        self._lock = threading.Lock()
        self._fh = None
        self._size = 0
        self._dirty = False
        self._last_beat = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.start: Optional[StoreStart] = None

    @staticmethod
    def _encode(identity: str, nonce: str, expiry_ms: int) -> bytes:
        body = json.dumps([identity, nonce, int(expiry_ms)], separators=(",", ":"),
                          ensure_ascii=True).encode("ascii")
        return b"%08x\t%s\n" % (zlib.crc32(body) & 0xFFFFFFFF, body)

    @staticmethod
    def _decode(line: bytes):
        try:
            crc_hex, _, body = line.partition(b"\t")
            if len(crc_hex) != 8 or int(crc_hex, 16) != (zlib.crc32(body) & 0xFFFFFFFF):
                return None
            rec = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return None
        if (isinstance(rec, list) and len(rec) == 3 and isinstance(rec[0], str)
                and isinstance(rec[1], str) and isinstance(rec[2], int) and not isinstance(rec[2], bool)):
            return rec[0], rec[1], rec[2]
        return None

    def _read(self):
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read()
        except FileNotFoundError:
            return [], "missing"
        except OSError:
            return [], "damaged"
        if not raw:
            return [], "missing"
        parts = raw.split(b"\n")
        tail = parts.pop()
        torn = bool(tail)
        if not parts:
            return [], "missing"
        head = self._decode(parts[0])
        if head is None or head[0] != "#" + STORE_MAGIC:
            return [], "damaged"
        recs = []
        for i, line in enumerate(parts[1:], 1):
            rec = self._decode(line)
            if rec is None:
                if i == len(parts) - 1 and not torn:
                    torn = True
                    continue
                return [], "damaged"
            recs.append(rec)
        return recs, ("torn" if torn else "ok")

    def _read_alive(self) -> Optional[float]:
        try:
            with open(self.alive_path, "r", encoding="ascii") as fh:
                return float(fh.read().strip())
        except (OSError, ValueError):
            return None

    def _beat(self, now: float) -> None:
        self._last_beat = now
        tmp = self.alive_path + ".tmp"
        try:
            with open(tmp, "w", encoding="ascii") as fh:
                fh.write(repr(now))
            os.replace(tmp, self.alive_path)
        except OSError:
            logger.debug("could not write the heartbeat", exc_info=True)

    def _write_all(self, live) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(self._encode("#" + STORE_MAGIC, str(int(self._clock() * 1000)), 0))
            for identity, nonce, expiry_ms in live:
                fh.write(self._encode(identity, nonce, expiry_ms))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        self._fh = open(self.path, "ab", buffering=0)
        self._size = os.path.getsize(self.path)
        self._dirty = False

    def open(self):
        os.makedirs(self.directory, exist_ok=True)
        now = self._clock()
        recs, state = self._read()
        beat = self._read_alive()
        live = [r for r in recs if r[2] / 1000.0 > now]
        quiet_until, note = 0.0, ""
        if state == "missing":
            if beat is not None and now - beat < self.keep_s + QUIET_MARGIN_S:
                st = "missing_recent_activity"
                quiet_until = beat + self.keep_s + QUIET_MARGIN_S
                note = "no store, but a previous run was active inside the window"
            else:
                st = "fresh"
        elif state == "damaged":
            st = "damaged"
            quiet_until = (beat if beat is not None else now) + self.keep_s + QUIET_MARGIN_S
            note = "the store cannot be trusted; set aside"
            try:
                os.replace(self.path, f"{self.path}.damaged-{int(now)}")
            except OSError:
                logger.warning("could not set the damaged nonce store aside", exc_info=True)
        else:
            st = "reloaded" if state == "ok" else "reloaded_torn_tail"
        with self._lock:
            self._write_all(live)
            self._compact_at = max(self._base_compact, 2 * self._size)
        if self.fsync == "interval":
            self._thread = threading.Thread(target=self._sync_loop, daemon=True, name="nonce-store-sync")
            self._thread.start()
        self.start = StoreStart(state=st, loaded=len(live), expired=len(recs) - len(live),
                                quiet_until=quiet_until, note=note)
        if quiet_until > now:
            logger.warning("replay memory: %s; holding authenticated requests until %.0f s from now",
                           note, quiet_until - now)
        return live, self.start

    def _sync_loop(self) -> None:
        while not self._stop.wait(self._interval):
            fd = -1
            with self._lock:
                if self._dirty and self._fh is not None:
                    try:
                        fd = os.dup(self._fh.fileno())
                    except OSError:
                        logger.debug("nonce store could not duplicate its file", exc_info=True)
                    self._dirty = False
            if fd >= 0:
                try:
                    os.fsync(fd)
                except OSError:
                    logger.debug("nonce store sync failed", exc_info=True)
                finally:
                    os.close(fd)

    def append(self, identity: str, nonce: str, expiry_s: float) -> None:
        line = self._encode(identity, nonce, int(expiry_s * 1000))
        with self._lock:
            if self._fh is None:
                raise OSError("the nonce store is closed")
            try:
                self._fh.write(line)
                self._size += len(line)
                if self.fsync == "always":
                    os.fsync(self._fh.fileno())
                else:
                    self._dirty = True
            except ValueError as e:
                raise OSError(str(e)) from e
            now = self._clock()
            if now - self._last_beat >= STORE_HEARTBEAT_EVERY_S:
                self._beat(now)

    def needs_compaction(self) -> bool:
        return self._size > self._compact_at

    def compact(self, live) -> None:
        with self._lock:
            if self._fh is None:
                return
            self._fh.close()
            self._fh = None
            self._write_all(live)
            self._compact_at = max(self._base_compact, 2 * self._size)

    def close(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=5.0)
        with self._lock:
            if self._fh is not None:
                try:
                    os.fsync(self._fh.fileno())
                except OSError:
                    pass
                self._fh.close()
                self._fh = None
                self._beat(self._clock())


class _KeyMemory:
    __slots__ = ("seen", "buckets", "next_sweep")

    def __init__(self):
        self.seen: dict = {}
        self.buckets: dict = {}
        self.next_sweep = float("inf")


class NonceCache:
    def __init__(self, keep_s: float = 2 * PROOF_SKEW_S, maxlen: Optional[int] = None, *,
                 scoped: bool = True, per_key_max: Optional[int] = None,
                 total_max: int = MAX_NONCES_TOTAL, max_keys: int = MAX_NONCE_KEYS,
                 bucket_s: float = NONCE_BUCKET_S, store: Optional[NonceStore] = None,
                 quiet_s: float = 0.0, clock=time.time):
        self._keep_s = keep_s
        self._scoped = scoped
        self._maxlen = maxlen if maxlen is not None else MAX_NONCES
        self._per_key_max = per_key_max if per_key_max is not None else (
            maxlen if maxlen is not None else MAX_NONCES_PER_KEY)
        self._total_max = total_max
        self._max_keys = max_keys
        self._bucket_s = bucket_s
        self._lock = threading.Lock()
        self._flat: collections.OrderedDict = collections.OrderedDict()
        self._keys: dict = {}
        self._total = 0
        self.store = store
        self.start_report: Optional[StoreStart] = None
        self.quiet_until = 0.0
        if store is not None:
            live, report = store.open()
            for identity, nonce, expiry_ms in live:
                self._insert(identity, nonce, expiry_ms / 1000.0)
            self.start_report = report
            self.quiet_until = report.quiet_until
        elif quiet_s:
            self.quiet_until = clock() + quiet_s

    def __len__(self) -> int:
        return len(self._flat) if not self._scoped else self._total

    @property
    def _seen(self):
        return self

    def in_quiet_period(self, now: float) -> bool:
        return now < self.quiet_until

    def size_of(self, identity: str) -> int:
        ks = self._keys.get(identity)
        return len(ks.seen) if ks is not None else 0

    def close(self) -> None:
        if self.store is not None:
            self.store.close()

    def _insert(self, identity: str, nonce: str, expiry_s: float) -> None:
        ks = self._keys.get(identity)
        if ks is None:
            ks = self._keys[identity] = _KeyMemory()
        idx = int(expiry_s // self._bucket_s) + 1
        ks.seen[nonce] = idx
        ks.buckets.setdefault(idx, []).append(nonce)
        ks.next_sweep = min(ks.next_sweep, idx * self._bucket_s)
        self._total += 1

    def _sweep(self, ks: _KeyMemory, now: float) -> None:
        if now < ks.next_sweep:
            return
        for idx in [i for i in ks.buckets if i * self._bucket_s < now]:
            for n in ks.buckets.pop(idx):
                ks.seen.pop(n, None)
                self._total -= 1
        ks.next_sweep = min((i * self._bucket_s for i in ks.buckets), default=float("inf"))

    def _live(self, now: float):
        for identity, ks in self._keys.items():
            for nonce, idx in ks.seen.items():
                if idx * self._bucket_s >= now:
                    yield identity, nonce, int(idx * self._bucket_s * 1000)

    def check(self, identity: str, nonce: str, now: float) -> str:
        if not self._scoped:
            return "new" if self._add_flat(identity, nonce, now) else "replayed"
        with self._lock:
            ks = self._keys.get(identity)
            if ks is None:
                if len(self._keys) >= self._max_keys:
                    for ident in list(self._keys):
                        self._sweep(self._keys[ident], now)
                        if not self._keys[ident].seen:
                            del self._keys[ident]
                    if len(self._keys) >= self._max_keys:
                        return "full"
                ks = self._keys[identity] = _KeyMemory()
            self._sweep(ks, now)
            if nonce in ks.seen:
                return "replayed"
            if len(ks.seen) >= self._per_key_max or self._total >= self._total_max:
                return "full"
            expiry = now + self._keep_s
            self._insert(identity, nonce, expiry)
            if self.store is not None:
                try:
                    self.store.append(identity, nonce, expiry)
                    if self.store.needs_compaction():
                        self.store.compact(list(self._live(now)))
                except OSError:
                    logger.error("replay memory: could not write to the nonce store; refusing the request",
                                 exc_info=True)
                    idx = ks.seen.pop(nonce, None)
                    if idx is not None:
                        ks.buckets[idx].remove(nonce)
                        self._total -= 1
                    return "store_failed"
            return "new"

    def add(self, identity: str, nonce: str, now: float) -> bool:
        return self.check(identity, nonce, now) == "new"

    def _add_flat(self, identity: str, nonce: str, now: float) -> bool:
        key = (identity, nonce)
        with self._lock:
            while self._flat:
                oldest, until = next(iter(self._flat.items()))
                if until >= now and len(self._flat) < self._maxlen:
                    break
                self._flat.popitem(last=False)
            if key in self._flat:
                return False
            self._flat[key] = now + self._keep_s
            return True


def check_proof(key: bytes, purpose: str, identity: str, digest_hex: str, proof: Any,
                now: float, skew_s: float = PROOF_SKEW_S, check_fresh: bool = True) -> Optional[str]:
    try:
        ts_ms, nonce, mac = parse_proof(proof)
    except (ValueError, UnicodeDecodeError):
        return "malformed"
    if check_fresh and abs(now * 1000.0 - ts_ms) > skew_s * 1000.0:
        return "stale"
    if not hmac.compare_digest(mac, _proof_mac(key, purpose, identity, ts_ms, nonce, digest_hex)):
        return "invalid"
    return None


def body_digest(body: Any) -> str:
    return hashlib.sha256(_canon_json(json.loads(json.dumps(body)))).hexdigest()


def bind_digest(request_digest_hex: str, request_nonce: str, body: Any) -> str:
    h = hashlib.sha256()
    for part in ("mcp-v3/answer", request_digest_hex, request_nonce, body_digest(body)):
        h.update(part.encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def bind_channel(digest_hex: str, channel: str) -> str:
    if not channel:
        return digest_hex
    return hashlib.sha256(f"mcp-v3/channel\n{digest_hex}\n{channel}".encode("utf-8", "replace")).hexdigest()


def check_answer_proof(key: bytes, purpose: str, identity: str, request_digest_hex: str,
                       request_nonce: str, body: Any, proof: Any, *, now: float,
                       skew_s: float = PROOF_SKEW_S, nonces: Optional["NonceCache"] = None,
                       check_fresh: bool = True, check_replay: bool = True) -> Optional[str]:
    if proof is None or proof == "":
        return "missing"
    try:
        ts_ms, nonce, mac = parse_proof(proof)
    except (ValueError, UnicodeDecodeError):
        return "malformed"
    if check_fresh and abs(now * 1000.0 - ts_ms) > skew_s * 1000.0:
        return "stale"
    try:
        bound = bind_digest(request_digest_hex, request_nonce, body)
    except (TypeError, ValueError, RecursionError):
        return "malformed"
    if not hmac.compare_digest(mac, _proof_mac(key, purpose, identity, ts_ms, nonce, bound)):
        return "invalid"
    if check_replay and nonces is not None:
        verdict = nonces.check(identity, nonce, now)
        if verdict == "replayed":
            return "replayed"
        if verdict != "new":
            return "full"
    return None


class ProofSigner:
    channel_aware = True

    def __init__(self, key: bytes, purpose: str, identity: str, digest_of, *,
                 extra_headers: Optional[dict] = None, bind_channels: bool = True):
        self.key, self.purpose, self.identity = key, purpose, identity
        self._digest_of = digest_of
        self._extra = dict(extra_headers or {})
        self._bind_channels = bind_channels
        self.digest: Optional[str] = None
        self.nonce: Optional[str] = None
        self.channel = ""

    def __call__(self, data: bytes, channel: str = "") -> dict:
        self.channel = channel if self._bind_channels else ""
        self.digest = bind_channel(self._digest_of(data), self.channel)
        proof = make_proof(self.key, self.purpose, self.identity, self.digest)
        self.nonce = parse_proof(proof)[1]
        headers = {AUTH_HEADER: proof, **self._extra}
        if self.channel:
            headers[CHANNEL_HEADER] = self.channel
        return headers

    def check_answer(self, answer_purpose: str, reply_headers, body: Any, *, now: Optional[float] = None,
                     nonces: Optional["NonceCache"] = None, skew_s: float = PROOF_SKEW_S,
                     check_fresh: bool = True, check_replay: bool = True) -> Optional[str]:
        if self.digest is None or self.nonce is None:
            return "invalid"
        proof = reply_headers.get(RESULT_HEADER) if reply_headers is not None else None
        return check_answer_proof(self.key, answer_purpose, self.identity, self.digest, self.nonce, body, proof,
                                  now=time.time() if now is None else now, skew_s=skew_s, nonces=nonces,
                                  check_fresh=check_fresh, check_replay=check_replay)


def _as_key(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return bytes.fromhex(str(value).strip())


def load_host_keys(server_ids: list, cli_pairs: Optional[list] = None,
                   environ: Optional[dict] = None) -> Optional[dict]:
    env = os.environ if environ is None else environ
    keys: dict = {}
    for pair in cli_pairs or []:
        sid, _, hexkey = pair.partition("=")
        if sid and hexkey:
            keys[sid.strip()] = _as_key(hexkey)
    key_dir = env.get("MCP_HOST_KEY_DIR", "")
    for sid in server_ids:
        if sid in keys:
            continue
        path = os.path.join(key_dir, f"{sid}.key") if key_dir else ""
        if path and os.path.isfile(path):
            with open(path, "r", encoding="ascii") as fh:
                keys[sid] = _as_key(fh.read())
    single = env.get("MCP_HOST_KEY", "")
    if single and len(server_ids) == 1 and server_ids[0] not in keys:
        keys[server_ids[0]] = _as_key(single)
    return {sid: keys[sid] for sid in server_ids if sid in keys} or None


def _get_json(url: str, timeout: float = DEFAULT_TIMEOUT_S, tls: Optional[TlsConfig] = None,
              expect_name: Optional[str] = None) -> dict:
    if url.startswith("https://"):
        return _tls_exchange("GET", url, None, {}, None, None, None, timeout, tls, expect_name)
    with _OPENER.open(url, timeout=timeout) as resp:
        return json.loads(_read_limited(resp).decode("utf-8"))


class Reason:
    HOST_SECRET_NOT_CONFIGURED = "host_secret_not_configured"
    HOST_SECRET_MISSING = "host_secret_missing"
    HOST_SECRET_INVALID = "host_secret_invalid"
    MALFORMED_REQUEST = "malformed_request"
    BODY_TOO_LARGE = "body_too_large"
    MALFORMED_TOKEN = "malformed_token"
    BAD_SIGNATURE = "bad_signature"
    UNKNOWN_CAPABILITY = "unknown_capability"
    REVOKED_PARENT_RETURNED = "revoked_parent_returned"
    HOLDER_NOT_STATED = "holder_not_stated"
    WRONG_HOLDER = "wrong_holder"
    TRACE_MISMATCH = "trace_mismatch"
    PARENT_SPAN_MISMATCH = "parent_span_mismatch"
    CONCURRENT_DELEGATION = "concurrent_delegation"
    DEPTH_EXCEEDED = "depth_exceeded"
    FANOUT_EXCEEDED = "fanout_exceeded"
    SCOPE_VIOLATION = "scope_violation"
    SCOPE_WIDENING = "scope_widening"
    BUDGET_WIDENING = "budget_widening"
    UNKNOWN_CALLEE = "unknown_callee"
    INTERNAL_ERROR = "internal_error"
    HOST_PROOF_MISSING = "host_proof_missing"
    HOST_PROOF_MALFORMED = "host_proof_malformed"
    HOST_PROOF_INVALID = "host_proof_invalid"
    HOST_PROOF_STALE = "host_proof_stale"
    HOST_PROOF_REPLAYED = "host_proof_replayed"
    HOST_AUTH_NOT_CONFIGURED = "host_auth_not_configured"
    HOST_PROOF_RATE_LIMITED = "host_proof_rate_limited"
    REPLAY_STORE_FAILED = "replay_store_failed"
    RESTART_QUIET_PERIOD = "restart_quiet_period"
    RESULT_PROOF_MISSING = "result_proof_missing"
    RESULT_PROOF_MALFORMED = "result_proof_malformed"
    RESULT_PROOF_INVALID = "result_proof_invalid"
    RESULT_PROOF_STALE = "result_proof_stale"
    RESULT_PROOF_REPLAYED = "result_proof_replayed"
    RESULT_PROOF_RATE_LIMITED = "result_proof_rate_limited"
    REPLY_PROOF_MISSING = "reply_proof_missing"
    REPLY_PROOF_MALFORMED = "reply_proof_malformed"
    REPLY_PROOF_INVALID = "reply_proof_invalid"
    REPLY_PROOF_STALE = "reply_proof_stale"
    REPLY_PROOF_REPLAYED = "reply_proof_replayed"
    REPLY_PROOF_RATE_LIMITED = "reply_proof_rate_limited"
    CHANNEL_MISMATCH = "channel_mismatch"
    CREDENTIAL_IN_ARGUMENTS = "credential_in_arguments"
    WRONG_TOKEN_KIND = "wrong_token_kind"
    GRANT_WIDENING = "grant_widening"
    GRANT_USES_EXCEEDED = "grant_uses_exceeded"
    GRANT_LIMIT_REACHED = "grant_limit_reached"
    GRANT_USED_UP = "grant_used_up"
    GRANT_EXPIRED = "grant_expired"
    GRANT_CHAIN_TORN_DOWN = "grant_chain_torn_down"


_ANSWER_REASONS = {
    "result": {"missing": Reason.RESULT_PROOF_MISSING, "malformed": Reason.RESULT_PROOF_MALFORMED,
               "invalid": Reason.RESULT_PROOF_INVALID, "stale": Reason.RESULT_PROOF_STALE,
               "replayed": Reason.RESULT_PROOF_REPLAYED, "full": Reason.RESULT_PROOF_RATE_LIMITED},
    "reply": {"missing": Reason.REPLY_PROOF_MISSING, "malformed": Reason.REPLY_PROOF_MALFORMED,
              "invalid": Reason.REPLY_PROOF_INVALID, "stale": Reason.REPLY_PROOF_STALE,
              "replayed": Reason.REPLY_PROOF_REPLAYED, "full": Reason.REPLY_PROOF_RATE_LIMITED},
}


class AnswerRefused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


SWITCHES = ("signature", "holder_binding", "revoke_on_return",
            "host_secret", "depth_fanout", "narrowing")


SWITCHES_V2 = ("host_proof", "replay_guard", "refusal_markers",
               "grant_single_use", "grant_narrowing", "grant_teardown")


SWITCHES_V3 = ("result_proof", "reply_proof", "nonce_per_key", "persist_nonces",
               "channel_binding", "outbound_guard")


HOST_AUTH_MODES = ("shared_secret", "per_host")

ANY = "*"
_EMPTY: frozenset = frozenset()


@dataclass
class DelegationPolicy:
    signature: bool = True
    holder_binding: bool = True
    revoke_on_return: bool = True
    host_secret: bool = True
    depth_fanout: bool = True
    narrowing: bool = True
    max_depth: int = 4
    max_fanout: int = 16
    scope_policy: Optional[dict] = None
    host_auth: str = "per_host"
    host_proof: bool = True
    replay_guard: bool = True
    refusal_markers: bool = True
    grant_single_use: bool = True
    grant_narrowing: bool = True
    grant_teardown: bool = True
    max_grants_per_call: int = 2
    max_grant_uses: int = 1
    grant_ttl_s: float = 300.0
    proof_skew_s: float = PROOF_SKEW_S
    result_proof: bool = True
    reply_proof: bool = True
    nonce_per_key: bool = True
    persist_nonces: bool = True
    channel_binding: bool = True
    outbound_guard: bool = True
    nonce_cap_per_key: int = MAX_NONCES_PER_KEY
    replay_fsync: str = "interval"
    quiet_period_s: float = 0.0

    def __post_init__(self):
        if self.host_auth not in HOST_AUTH_MODES:
            raise ValueError(f"host_auth must be one of {HOST_AUTH_MODES}")
        if self.replay_fsync not in STORE_FSYNC_MODES:
            raise ValueError(f"replay_fsync must be one of {STORE_FSYNC_MODES}")

    @classmethod
    def v2(cls, **over) -> "DelegationPolicy":
        return cls(host_auth="per_host", **over)

    @classmethod
    def shared_secret(cls, **over) -> "DelegationPolicy":
        return cls(host_auth="shared_secret", **over)

    def switches(self) -> dict:
        return {name: getattr(self, name) for name in SWITCHES}

    def scope_for(self, holder: str):
        if self.scope_policy is None:
            return ANY
        entry = self.scope_policy.get(holder, self.scope_policy.get("*", _EMPTY))
        return _scope_normalise(entry)


def _scope_normalise(entry) -> Any:
    if entry == ANY:
        return ANY
    pairs = frozenset((str(c), str(t)) for c, t in entry)
    if len(pairs) > MAX_SCOPE_PAIRS:
        raise ValueError(f"a scope may list at most {MAX_SCOPE_PAIRS} pairs; use '*' for the rest")
    return pairs


def _scope_allows(scope, callee: str, tool: str) -> bool:
    if scope == ANY:
        return True
    return (callee, tool) in scope or (callee, ANY) in scope


def _scope_intersect(a, b):
    if a == ANY:
        return b
    if b == ANY:
        return a
    return frozenset({p for p in a if _scope_allows(b, *p)} |
                     {p for p in b if _scope_allows(a, *p)})


def _scope_subset(child, parent) -> bool:
    if parent == ANY:
        return True
    if child == ANY:
        return False
    return all(_scope_allows(parent, *p) for p in child)


def _scope_to_json(scope):
    return ANY if scope == ANY else sorted([c, t] for c, t in scope)


def _scope_from_json(raw):
    if raw == ANY:
        return ANY
    if not isinstance(raw, list) or len(raw) > MAX_SCOPE_PAIRS:
        raise ValueError("bad scope")
    pairs = []
    for item in raw:
        if not (isinstance(item, (list, tuple)) and len(item) == 2
                and all(isinstance(x, str) for x in item)):
            raise ValueError("bad scope pair")
        pairs.append((item[0], item[1]))
    return frozenset(pairs)


@dataclass(frozen=True)
class Capability:
    cid: str
    trace: str
    span: str
    holder: str
    depth: int
    budget: int
    scope: Any
    token: str = ""


_TOKEN_PREFIX = "mcp1"
_B64 = re.compile(r"^[A-Za-z0-9_-]*$")


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not _B64.match(text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _short(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()[:12]


def _clip(value: Any, n: int = 96) -> Any:
    return value[:n] if isinstance(value, str) else value


class SecurityLog:
    def __init__(self, path: Optional[str] = None, maxlen: int = 20000,
                 max_file_bytes: int = 64 * 1024 * 1024):
        self.path = path if path is not None else (os.environ.get("MCP_SECURITY_LOG") or None)
        self._events: collections.deque = collections.deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._max_file_bytes = max_file_bytes
        self._file_bytes: Optional[int] = None
        self.file_full = False

    def record(self, reason: str, event_kind: str = "delegation_refused", **fields) -> dict:
        event = {"ts": round(time.time(), 6), "event": event_kind,
                 "reason": reason}
        event.update({k: _clip(v) for k, v in fields.items() if v is not None})
        with self._lock:
            self._events.append(event)
            if self.path and not self.file_full:
                try:
                    if self._file_bytes is None:
                        self._file_bytes = os.path.getsize(self.path) if os.path.exists(self.path) else 0
                    line = json.dumps(event) + "\n"
                    if self._file_bytes + len(line) > self._max_file_bytes:
                        self.file_full = True
                        line = json.dumps({"ts": event["ts"], "event": "log_file_full",
                                           "reason": "max_file_bytes"}) + "\n"
                    with open(self.path, "a", encoding="utf-8") as fh:
                        fh.write(line)
                    self._file_bytes += len(line)
                except OSError as e:
                    logger.warning("security log write failed: %s", e)
        logger.warning("delegation refused: %s", reason)
        return event

    def events(self, reason: Optional[str] = None) -> list:
        with self._lock:
            return [e for e in self._events if reason is None or e["reason"] == reason]

    def count(self, reason: Optional[str] = None) -> int:
        return len(self.events(reason))

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


class _Refusal(Exception):
    def __init__(self, reason: str, status: int = 403, **ctx):
        super().__init__(reason)
        self.reason = reason
        self.status = status
        self.ctx = ctx


ACTIVE, REVOKING, REVOKED = "active", "revoking", "revoked"


class _Activation:
    def __init__(self, cap: Capability, trace_ctx, registry):
        self.cap = cap
        self.trace_ctx = trace_ctx
        self.registry = registry
        self.state = ACTIVE
        self.used = 0
        self.inflight = False
        self.grants_issued = 0
        self.cond = threading.Condition()


GRANT_PREFIX = "mcp2g"
MAX_LIVE_GRANTS = 10000
MAX_PURPOSE_CHARS = 64
MAX_MARKERS_PER_CAPABILITY = 8
EXHAUSTED, TORN_DOWN = "exhausted", "torn_down"


@dataclass(frozen=True)
class Grant:
    gid: str
    trace: str
    parent_cid: str
    parent_span: str
    holder: str
    depth: int
    uses: int
    budget: int
    scope: Any
    exp: float
    purpose: str = ""
    token: str = ""


class _GrantState:
    def __init__(self, grant: Grant, trace_ctx, registry):
        self.grant = grant
        self.registry = registry
        try:
            self._trace_ref = weakref.ref(trace_ctx)
        except TypeError:
            self._trace_ref = lambda _c=trace_ctx: _c
        self.state = ACTIVE
        self.used = 0
        self.inflight = False
        self.cont_ctx = None
        self.cond = threading.Condition()

    def trace_ctx(self):
        return self._trace_ref()


def _chain_root_has_ended(trace_ctx) -> bool:
    try:
        for rec in list(getattr(trace_ctx, "spans", None) or []):
            if getattr(rec, "parent_span_id", None) is None and not getattr(rec, "tool_name", ""):
                return getattr(rec, "end_time", None) is not None
    except Exception:
        logger.debug("could not read the chain's root span", exc_info=True)
    return False


def _sanitise_purpose(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value[:MAX_PURPOSE_CHARS] if ch.isprintable())


@dataclass
class _Frame:
    activation: _Activation
    want_scope: Any = None
    want_budget: Optional[int] = None


_TLS = threading.local()


def _current_frame() -> Optional[_Frame]:
    return getattr(_TLS, "frame", None)


def _attach_parent_context(trace_ctx, parent_span_id: str):
    try:
        from opentelemetry import context as otel_context, trace as otel_trace
        for rec in reversed(getattr(trace_ctx, "spans", [])):
            if rec.span_id == parent_span_id:
                live = getattr(rec, "_otel_span", None)
                if live is not None:
                    return otel_context.attach(otel_trace.set_span_in_context(live))
                break
    except Exception:
        logger.debug("could not attach the parent span context", exc_info=True)
    return None


def _detach_context(token) -> None:
    if token is None:
        return
    try:
        from opentelemetry import context as otel_context
        otel_context.detach(token)
    except Exception:
        logger.debug("could not detach the span context", exc_info=True)


MARKER_ATTR = "mcp.gateway.marker"


def _start_marker_span(trace_ctx, parent_span_id: str, name: str, attributes: dict):
    try:
        from opentelemetry import trace as otel_trace
        tracer = getattr(trace_ctx, "_tracer", None) or otel_trace.get_tracer("mcp.gateway")
        parent_ctx = None
        for rec in reversed(list(getattr(trace_ctx, "spans", []))):
            if rec.span_id == parent_span_id:
                live = getattr(rec, "_otel_span", None)
                if live is not None:
                    parent_ctx = otel_trace.set_span_in_context(live)
                break
        attrs = {"mcp.chain.trace_id": getattr(trace_ctx, "trace_id", "") or "", MARKER_ATTR: True}
        attrs.update({k: (v if isinstance(v, (bool, int, float)) else str(_clip(v)))
                      for k, v in attributes.items() if v is not None})
        return tracer.start_span(name, context=parent_ctx, attributes=attrs)
    except Exception:
        logger.debug("could not write a marker span", exc_info=True)
        return None


def _end_marker_span(span) -> None:
    if span is not None:
        try:
            span.end()
        except Exception:
            logger.debug("could not end a marker span", exc_info=True)


def refusal_markers_in(trace_ctx) -> list:
    out = []
    try:
        for s in trace_ctx.get_otel_spans():
            attrs = dict(s.attributes or {})
            if attrs.get(MARKER_ATTR):
                out.append({"name": s.name, **{k: v for k, v in attrs.items()
                                               if k.startswith("mcp.gateway.")}})
    except Exception:
        logger.debug("could not read marker spans", exc_info=True)
    return out


class CapabilityAuthority:
    REVOKE_WAIT_S = 10.0
    MAX_REVOKED_KEPT = 50000
    MAX_MARKER_COUNTS = 50000

    MAX_CHAIN_USERS = 100000

    def __init__(self, policy: Optional[DelegationPolicy] = None,
                 security_log: Optional[SecurityLog] = None, *,
                 master_key: Any = None, clock=time.time, state_dir: Optional[str] = None):
        self.policy = policy or DelegationPolicy()
        self.security_log = security_log or SecurityLog()
        master_key_given_by_env = master_key is None and bool(os.environ.get("MCP_GATEWAY_MASTER_KEY"))
        if master_key is None:
            master_key = os.environ.get("MCP_GATEWAY_MASTER_KEY") or secrets.token_bytes(32)
        self._master = _as_key(master_key)
        if len(self._master) < 16:
            raise ValueError("the master key must be at least 16 bytes")
        self._key = hmac.new(self._master, b"mcp-v2/token-signing", hashlib.sha256).digest()
        self._clock = clock
        self._lock = threading.RLock()
        self._active: dict = {}
        self._revoked: collections.OrderedDict = collections.OrderedDict()
        self._revoked_ctx: collections.OrderedDict = collections.OrderedDict()
        self._marks: collections.OrderedDict = collections.OrderedDict()
        pol = self.policy
        state_dir = state_dir if state_dir is not None else (os.environ.get("MCP_STATE_DIR") or None)
        if (state_dir is None and master_key_given_by_env and pol.persist_nonces
                and pol.host_auth == "per_host"):
            state_dir = os.path.join(tempfile.gettempdir(), "mcp_state",
                                     "gateway-" + hashlib.sha256(self._master).hexdigest()[:12])
        self.state_dir = state_dir
        store = (NonceStore(os.path.join(state_dir, "gateway"), "request-proofs", keep_s=2 * pol.proof_skew_s,
                            fsync=pol.replay_fsync, clock=clock)
                 if (state_dir and pol.persist_nonces and pol.host_auth == "per_host") else None)
        self._nonces = NonceCache(keep_s=2 * pol.proof_skew_s, scoped=pol.nonce_per_key,
                                  per_key_max=pol.nonce_cap_per_key, store=store,
                                  quiet_s=pol.quiet_period_s if store is None else 0.0, clock=clock)
        self._answer_nonces = NonceCache(keep_s=2 * pol.proof_skew_s, scoped=pol.nonce_per_key,
                                         per_key_max=pol.nonce_cap_per_key, clock=clock)
        self._req = threading.local()
        self._chain_users: collections.OrderedDict = collections.OrderedDict()
        self.outbound_filter: Optional[Callable[[Any], Optional[str]]] = None
        self._grants: dict = {}
        self._torn_down: collections.OrderedDict = collections.OrderedDict()
        self.audit: collections.deque = collections.deque(maxlen=20000)
        self.grant_audit: collections.deque = collections.deque(maxlen=20000)
        self.accepted = 0

    def host_key(self, host_id: str) -> bytes:
        return derive_host_key(self._master, host_id)

    def host_key_hex(self, host_id: str) -> str:
        return self.host_key(host_id).hex()

    def begin_call(self, host_id: str, purpose: str = "call") -> ProofSigner:
        return ProofSigner(self.host_key(host_id), purpose, host_id,
                           lambda data: hashlib.sha256(data).hexdigest(),
                           extra_headers={HOST_HEADER: host_id}, bind_channels=self.policy.channel_binding)

    def call_signer(self, host_id: str, purpose: str = "call"):
        return self.begin_call(host_id, purpose)

    def check_result(self, signer: ProofSigner, reply_headers, body: Any) -> None:
        pol = self.policy
        if pol.host_auth != "per_host" or not pol.result_proof:
            return
        why = signer.check_answer("result", reply_headers, body, now=self._clock(),
                                  nonces=self._answer_nonces, skew_s=pol.proof_skew_s,
                                  check_fresh=pol.replay_guard, check_replay=pol.replay_guard)
        if why is not None:
            raise AnswerRefused(_ANSWER_REASONS["result"][why])

    def refuse_result(self, reason: str, host_id: str, tool: str, trace_ctx, token: str = "") -> str:
        ctx = {"presenter": host_id, "holder": host_id, "callee": host_id, "tool": tool,
               "trace": getattr(trace_ctx, "trace_id", None), "cap": _short(token) if token else None}
        self.security_log.record(reason, event_kind="result_refused", **ctx)
        self._mark_refusal("result", reason, token, ctx)
        return f"Error: remote result refused ({reason})"

    def begin_request(self, *, channel: str = "", names=None, stated_channel: str = "") -> None:
        self._req.channel = channel
        self._req.names = names
        self._req.stated = stated_channel
        self._req.auth = collections.OrderedDict()

    def _remember_auth(self, req: Any, presenter: str, bound: str, nonce: str) -> None:
        auth = getattr(self._req, "auth", None)
        if auth is None:
            auth = self._req.auth = collections.OrderedDict()
        auth[id(req)] = (presenter, bound, nonce)
        while len(auth) > 32:
            auth.popitem(last=False)

    def reply_headers(self, body: Any, req: Any = None) -> dict:
        auths = getattr(self._req, "auth", None)
        found = auths.pop(id(req), None) if auths else None
        if found is None or self.policy.host_auth != "per_host" or not self.policy.reply_proof:
            return {}
        presenter, bound, nonce = found
        return {RESULT_HEADER: make_proof(self.host_key(presenter), "reply", presenter,
                                          bind_digest(bound, nonce, body))}

    def bind_chain_user(self, trace_id: str, user) -> None:
        with self._lock:
            self._chain_users[trace_id] = user
            self._chain_users.move_to_end(trace_id)
            while len(self._chain_users) > self.MAX_CHAIN_USERS:
                self._chain_users.popitem(last=False)

    def chain_user(self, trace_id: str):
        with self._lock:
            return self._chain_users.get(trace_id)

    def unbind_chain_user(self, trace_id: str) -> None:
        with self._lock:
            self._chain_users.pop(trace_id, None)

    def check_outbound(self, arguments: Any) -> Optional[str]:
        flt = self.outbound_filter
        if flt is None or not self.policy.outbound_guard:
            return None
        try:
            return flt(arguments)
        except Exception:
            logger.exception("outbound filter failed; refusing the call")
            return Reason.INTERNAL_ERROR

    def provision_key_dir(self, host_ids, directory: Optional[str] = None) -> str:
        directory = directory or tempfile.mkdtemp(prefix="mcp_host_keys_")
        os.makedirs(directory, exist_ok=True)
        for sid in host_ids:
            path = os.path.join(directory, f"{sid}.key")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(self.host_key_hex(sid))
        return directory

    def _new_cid(self) -> str:
        return secrets.token_hex(16)

    def _sign(self, body_b64: str) -> str:
        mac = hmac.new(self._key, f"{_TOKEN_PREFIX}.{body_b64}".encode("ascii"),
                       hashlib.sha256).digest()
        return _b64e(mac)

    def _encode(self, cap: Capability) -> str:
        body = json.dumps({"cid": cap.cid, "trace": cap.trace, "span": cap.span,
                           "holder": cap.holder, "depth": cap.depth,
                           "budget": cap.budget, "scope": _scope_to_json(cap.scope)},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
        body_b64 = _b64e(body)
        return f"{_TOKEN_PREFIX}.{body_b64}.{self._sign(body_b64)}"

    @staticmethod
    def _parse(token: Any):
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise ValueError("bad token")
        parts = token.split(".")
        if len(parts) not in (2, 3) or parts[0] != _TOKEN_PREFIX:
            raise ValueError("bad token shape")
        body_b64 = parts[1]
        sig_b64 = parts[2] if len(parts) == 3 else ""
        raw = json.loads(_b64d(body_b64).decode("utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("bad body")
        cid, trace, span, holder = (raw.get(k) for k in ("cid", "trace", "span", "holder"))
        depth, budget = raw.get("depth"), raw.get("budget")
        if not all(isinstance(x, str) for x in (cid, trace, span, holder)) or not cid:
            raise ValueError("bad field")
        if not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= MAX_BUDGET
                   for x in (depth, budget)):
            raise ValueError("bad number")
        cap = Capability(cid=cid, trace=trace, span=span, holder=holder,
                         depth=depth, budget=budget,
                         scope=_scope_from_json(raw.get("scope")), token=token)
        return cap, body_b64, sig_b64

    def mint(self, trace_ctx, registry, holder: str, tool_name: str = "") -> Capability:
        pol = self.policy
        depth = int(getattr(trace_ctx, "_nesting_depth", 0) or 0)
        scope = pol.scope_for(holder)
        budget = pol.max_fanout
        frame = _current_frame()
        if frame is not None and frame.activation.cap.trace != (getattr(trace_ctx, "trace_id", "") or ""):
            frame = None
        if frame is not None:
            parent = frame.activation.cap
            depth = max(depth, parent.depth + 1)
            if pol.narrowing:
                scope = _scope_intersect(scope, parent.scope)
                if frame.want_scope is not None:
                    scope = _scope_intersect(scope, frame.want_scope)
                budget = min(budget, parent.budget)
                if frame.want_budget is not None:
                    budget = min(budget, frame.want_budget)
            else:
                if frame.want_scope is not None:
                    scope = frame.want_scope
                if frame.want_budget is not None:
                    budget = frame.want_budget
        span = getattr(trace_ctx, "current_span_id", None) or ""
        cap = Capability(cid=self._new_cid(), trace=getattr(trace_ctx, "trace_id", "") or "",
                         span=span, holder=holder, depth=depth, budget=budget, scope=scope)
        cap = replace(cap, token=self._encode(cap))
        with self._lock:
            self._active[cap.cid] = _Activation(cap, trace_ctx, registry)
        return cap

    def revoke(self, cap: Capability) -> None:
        if not self.policy.revoke_on_return:
            return
        with self._lock:
            act = self._active.get(cap.cid)
        if act is None:
            return
        with act.cond:
            act.state = REVOKING
            deadline = time.monotonic() + self.REVOKE_WAIT_S
            while act.inflight and time.monotonic() < deadline:
                act.cond.wait(0.05)
            act.state = REVOKED
        with self._lock:
            self._active.pop(cap.cid, None)
            self._revoked[cap.cid] = (cap.trace, cap.holder, time.time())
            try:
                self._revoked_ctx[cap.cid] = weakref.ref(act.trace_ctx)
            except TypeError:
                pass
            while len(self._revoked) > self.MAX_REVOKED_KEPT:
                self._revoked.popitem(last=False)
            while len(self._revoked_ctx) > self.MAX_REVOKED_KEPT:
                self._revoked_ctx.popitem(last=False)

    def _authenticate_host(self, req: dict, presented: Optional[str], presenter: Optional[str],
                           expected_secret: str, purpose: str) -> None:
        pol = self.policy
        if pol.host_auth == "per_host":
            if not pol.host_proof:
                try:
                    if isinstance(presenter, str) and presenter and len(presenter) <= MAX_HOST_ID_CHARS:
                        self._remember_auth(req, presenter,
                                            bind_channel(request_digest(req),
                                                         getattr(self._req, "channel", "") if pol.channel_binding else ""),
                                            parse_proof(presented)[1])
                except (TypeError, ValueError, RecursionError, UnicodeDecodeError):
                    pass
                return
            if not isinstance(presenter, str) or not presenter or len(presenter) > MAX_HOST_ID_CHARS:
                raise _Refusal(Reason.HOLDER_NOT_STATED, 401)
            if presented is None or presented == "":
                raise _Refusal(Reason.HOST_PROOF_MISSING, 401)
            try:
                _ts_ms, nonce, _mac = parse_proof(presented)
            except (ValueError, UnicodeDecodeError):
                raise _Refusal(Reason.HOST_PROOF_MALFORMED, 401)
            now = self._clock()
            if pol.replay_guard and abs(now * 1000.0 - _ts_ms) > pol.proof_skew_s * 1000.0:
                raise _Refusal(Reason.HOST_PROOF_STALE, 401)
            try:
                digest = request_digest(req)
            except (TypeError, ValueError, RecursionError):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            channel = getattr(self._req, "channel", "") if pol.channel_binding else ""
            if channel:
                names = getattr(self._req, "names", None) or frozenset()
                if presenter not in names:
                    raise _Refusal(Reason.CHANNEL_MISMATCH, 401)
                stated = getattr(self._req, "stated", "")
                if stated != channel:
                    raise _Refusal(Reason.CHANNEL_MISMATCH, 401)
            bound = bind_channel(digest, channel)
            verdict = check_proof(self.host_key(presenter), purpose, presenter, bound,
                                  presented, now, check_fresh=False)
            if verdict is not None:
                raise _Refusal(Reason.HOST_PROOF_INVALID, 401)
            if pol.replay_guard:
                if self._nonces.in_quiet_period(now):
                    raise _Refusal(Reason.RESTART_QUIET_PERIOD, 503)
                seen = self._nonces.check(presenter, nonce, now)
                if seen == "replayed":
                    raise _Refusal(Reason.HOST_PROOF_REPLAYED, 401)
                if seen == "full":
                    raise _Refusal(Reason.HOST_PROOF_RATE_LIMITED, 429)
                if seen != "new":
                    raise _Refusal(Reason.REPLAY_STORE_FAILED, 503)
            self._remember_auth(req, presenter, bound, nonce)
            return
        if pol.host_secret:
            if not expected_secret:
                raise _Refusal(Reason.HOST_SECRET_NOT_CONFIGURED, 401)
            if presented is None or presented == "":
                raise _Refusal(Reason.HOST_SECRET_MISSING, 401)
            if not _same_secret(presented, expected_secret):
                raise _Refusal(Reason.HOST_SECRET_INVALID, 401)

    def _refusal_reply(self, r: "_Refusal", ctx: dict, token: Any, kind: str = "delegation"):
        ctx.update(r.ctx)
        self.security_log.record(r.reason, event_kind=f"{kind}_refused", **ctx)
        self._mark_refusal(kind, r.reason, token, ctx)
        what = "grant" if kind == "grant" else "delegation"
        return r.status, {"result": f"Error: {what} refused ({r.reason})",
                          "refused": True, "reason": r.reason}

    def _verified_owner(self, token: Any):
        if not isinstance(token, str) or not token:
            return None
        try:
            if token.startswith(GRANT_PREFIX + "."):
                grant, body_b64, sig_b64 = self._parse_grant(token)
                if not _same_secret(sig_b64, self._sign_grant(body_b64)):
                    return None
                with self._lock:
                    gs = self._grants.get(grant.gid)
                ctx_ = gs.trace_ctx() if gs is not None else None
                return (ctx_, grant.parent_span, grant.gid) if ctx_ is not None else None
            cap, body_b64, sig_b64 = self._parse(token)
            if not _same_secret(sig_b64, self._sign(body_b64)):
                return None
            with self._lock:
                act = self._active.get(cap.cid)
                wref = self._revoked_ctx.get(cap.cid)
            ctx_ = act.trace_ctx if act is not None else (wref() if wref is not None else None)
            return (ctx_, cap.span, cap.cid) if ctx_ is not None else None
        except Exception:
            return None

    def _mark_refusal(self, kind: str, reason: str, token: Any, ctx: dict) -> None:
        if not self.policy.refusal_markers:
            return
        try:
            owner = self._verified_owner(token)
            if owner is None:
                return
            trace_ctx, parent_span, ident = owner
            with self._lock:
                n = self._marks.get(ident, 0)
                if n >= MAX_MARKERS_PER_CAPABILITY:
                    return
                self._marks[ident] = n + 1
                while len(self._marks) > self.MAX_MARKER_COUNTS:
                    self._marks.popitem(last=False)

            def safe(v):
                return _sanitise_purpose(v) if isinstance(v, str) else None
            span = _start_marker_span(trace_ctx, parent_span, f"gateway.{kind}_refused:{reason}", {
                "mcp.gateway.kind": f"{kind}_refused",
                "mcp.gateway.refusal.reason": reason,
                "mcp.gateway.refusal.presenter": safe(ctx.get("presenter")),
                "mcp.gateway.refusal.holder": safe(ctx.get("holder")),
                "mcp.gateway.refusal.callee": safe(ctx.get("callee")),
                "mcp.gateway.refusal.tool": safe(ctx.get("tool")),
                "mcp.gateway.refusal.cap": safe(ctx.get("cap")),
            })
            _end_marker_span(span)
        except Exception:
            logger.debug("could not mark a refusal", exc_info=True)

    def handle_delegation(self, req: Any, *, presented_secret: Optional[str],
                          presenter: Optional[str], expected_secret: str,
                          peer: str = "") -> tuple:
        pol = self.policy
        ctx: dict = {"presenter": presenter, "peer": peer}
        token = req.get("callback_token", "") if isinstance(req, dict) else ""
        try:
            if not isinstance(req, dict):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            ctx["cap"] = _short(token) if isinstance(token, str) and token else None
            ctx["callee"] = req.get("server_id") if isinstance(req.get("server_id"), str) else None
            ctx["tool"] = req.get("tool_name") if isinstance(req.get("tool_name"), str) else None

            self._authenticate_host(req, presented_secret, presenter, expected_secret, "delegate")

            if isinstance(token, str) and token.startswith(GRANT_PREFIX + "."):
                return self._delegate_with_grant(req, token, presenter, ctx)

            try:
                cap, body_b64, sig_b64 = self._parse(token)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                raise _Refusal(Reason.MALFORMED_TOKEN, 400)
            ctx["holder"] = cap.holder
            ctx["trace"] = cap.trace
            if pol.signature:
                if not _same_secret(sig_b64, self._sign(body_b64)):
                    raise _Refusal(Reason.BAD_SIGNATURE)

            callee, tool = req.get("server_id"), req.get("tool_name")
            args = req.get("arguments", {}) or {}
            if not (isinstance(callee, str) and isinstance(tool, str) and isinstance(args, dict)):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            child = req.get("child") or {}
            try:
                want_scope = (_scope_from_json(child["scope"]) if "scope" in child else None)
                want_budget = (max(0, min(int(child["budget"]), MAX_BUDGET))
                               if "budget" in child else None)
            except (ValueError, TypeError, KeyError, OverflowError):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)

            with self._lock:
                act = self._active.get(cap.cid)
                gone = self._revoked.get(cap.cid)
            if act is None:
                raise _Refusal(Reason.REVOKED_PARENT_RETURNED if gone is not None
                               else Reason.UNKNOWN_CAPABILITY)

            if pol.holder_binding:
                if not presenter:
                    raise _Refusal(Reason.HOLDER_NOT_STATED)
                if presenter != cap.holder:
                    raise _Refusal(Reason.WRONG_HOLDER)
                if req.get("trace_id") != cap.trace:
                    raise _Refusal(Reason.TRACE_MISMATCH)
                caller = cap.holder
            else:
                caller = req.get("caller_id", "remote")

            trace_ctx = act.trace_ctx
            with act.cond:
                if pol.revoke_on_return:
                    if act.state != ACTIVE:
                        raise _Refusal(Reason.REVOKED_PARENT_RETURNED)
                if act.inflight:
                    raise _Refusal(Reason.CONCURRENT_DELEGATION)
                if pol.revoke_on_return:
                    open_span = getattr(trace_ctx, "current_span_id", None) or ""
                    if open_span != cap.span:
                        raise _Refusal(Reason.PARENT_SPAN_MISMATCH)
                if pol.depth_fanout:
                    if cap.depth + 1 > pol.max_depth:
                        raise _Refusal(Reason.DEPTH_EXCEEDED)
                    if act.used >= cap.budget:
                        raise _Refusal(Reason.FANOUT_EXCEEDED)
                if pol.narrowing:
                    if not _scope_allows(cap.scope, callee, tool):
                        raise _Refusal(Reason.SCOPE_VIOLATION)
                    if want_scope is not None and not _scope_subset(want_scope, cap.scope):
                        raise _Refusal(Reason.SCOPE_WIDENING)
                    if want_budget is not None and want_budget > cap.budget:
                        raise _Refusal(Reason.BUDGET_WIDENING)
                leak = self.check_outbound(args)
                if leak:
                    raise _Refusal(leak)
                try:
                    target = act.registry.get_server(callee)
                except Exception:
                    raise _Refusal(Reason.UNKNOWN_CALLEE, 404)
                act.used += 1
                act.inflight = True
        except _Refusal as r:
            return self._refusal_reply(r, ctx, token, "delegation")
        except Exception as e:
            logger.exception("delegation decision failed")
            self.security_log.record(Reason.INTERNAL_ERROR, **ctx, detail=type(e).__name__)
            return 500, {"result": "Error: delegation refused (internal_error)",
                         "refused": True, "reason": Reason.INTERNAL_ERROR}

        with self._lock:
            self.accepted += 1
        self.audit.append({"trace": cap.trace, "holder": cap.holder, "caller": caller,
                           "callee": callee, "tool": tool, "depth": cap.depth + 1,
                           "cap": _short(token)})
        previous = _current_frame()
        _TLS.frame = _Frame(act, want_scope, want_budget)
        otel_token = _attach_parent_context(trace_ctx, cap.span)
        user = self.chain_user(cap.trace)
        extra = {"user": user} if user is not None else {}
        try:
            result = target.call_tool(tool, args, trace_ctx, is_nested=True, caller_id=caller, **extra)
        except Exception as e:
            result = f"Error: delegation failed ({e})"
        finally:
            _detach_context(otel_token)
            _TLS.frame = previous
            with act.cond:
                act.inflight = False
                act.cond.notify_all()
        return 200, {"result": result}

    def _sign_grant(self, body_b64: str) -> str:
        mac = hmac.new(self._key, f"{GRANT_PREFIX}.{body_b64}".encode("ascii"),
                       hashlib.sha256).digest()
        return _b64e(mac)

    def _encode_grant(self, g: Grant) -> str:
        body = json.dumps({"gid": g.gid, "trace": g.trace, "pcid": g.parent_cid,
                           "pspan": g.parent_span, "holder": g.holder, "depth": g.depth,
                           "uses": g.uses, "budget": g.budget,
                           "scope": _scope_to_json(g.scope), "exp": g.exp,
                           "purpose": g.purpose},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
        body_b64 = _b64e(body)
        return f"{GRANT_PREFIX}.{body_b64}.{self._sign_grant(body_b64)}"

    @staticmethod
    def _parse_grant(token: Any):
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise ValueError("bad token")
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != GRANT_PREFIX:
            raise ValueError("bad token shape")
        raw = json.loads(_b64d(parts[1]).decode("utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("bad body")
        gid, trace, pcid, pspan, holder = (raw.get(k) for k in ("gid", "trace", "pcid", "pspan", "holder"))
        if not all(isinstance(x, str) for x in (gid, trace, pcid, pspan, holder)) or not gid:
            raise ValueError("bad field")
        depth, uses, budget = raw.get("depth"), raw.get("uses"), raw.get("budget")
        if not all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= MAX_BUDGET
                   for x in (depth, uses, budget)):
            raise ValueError("bad number")
        exp = raw.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            raise ValueError("bad expiry")
        try:
            finite = math.isfinite(float(exp))
        except OverflowError:
            finite = False
        if not finite:
            raise ValueError("bad expiry")
        grant = Grant(gid=gid, trace=trace, parent_cid=pcid, parent_span=pspan, holder=holder,
                      depth=depth, uses=uses, budget=budget,
                      scope=_scope_from_json(raw.get("scope")), exp=float(exp),
                      purpose=_sanitise_purpose(raw.get("purpose")), token=token)
        return grant, parts[1], parts[2]

    def teardown_chain(self, trace_id: str) -> int:
        n = 0
        with self._lock:
            self._torn_down[trace_id] = time.time()
            while len(self._torn_down) > self.MAX_REVOKED_KEPT:
                self._torn_down.popitem(last=False)
            for gs in list(self._grants.values()):
                if gs.grant.trace == trace_id and gs.state == ACTIVE:
                    gs.state = TORN_DOWN
                    n += 1
        return n

    def live_grants(self, trace_id: Optional[str] = None) -> int:
        with self._lock:
            return sum(1 for gs in self._grants.values()
                       if gs.state == ACTIVE and (trace_id is None or gs.grant.trace == trace_id))

    def _sweep_grants(self) -> None:
        if len(self._grants) < 256:
            return
        now = self._clock()
        for gid in [g for g, gs in self._grants.items() if now > gs.grant.exp + 60.0]:
            self._grants.pop(gid, None)

    def handle_grant(self, req: Any, *, presented_secret: Optional[str],
                     presenter: Optional[str], expected_secret: str,
                     peer: str = "") -> tuple:
        pol = self.policy
        ctx: dict = {"presenter": presenter, "peer": peer}
        token = req.get("callback_token", "") if isinstance(req, dict) else ""
        try:
            if not isinstance(req, dict):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            ctx["cap"] = _short(token) if isinstance(token, str) and token else None
            self._authenticate_host(req, presented_secret, presenter, expected_secret, "grant")
            if isinstance(token, str) and token.startswith(GRANT_PREFIX + "."):
                raise _Refusal(Reason.WRONG_TOKEN_KIND)
            try:
                cap, body_b64, sig_b64 = self._parse(token)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                raise _Refusal(Reason.MALFORMED_TOKEN, 400)
            ctx["holder"] = cap.holder
            ctx["trace"] = cap.trace
            if pol.signature and not _same_secret(sig_b64, self._sign(body_b64)):
                raise _Refusal(Reason.BAD_SIGNATURE)
            with self._lock:
                act = self._active.get(cap.cid)
                gone = self._revoked.get(cap.cid)
            if act is None:
                raise _Refusal(Reason.REVOKED_PARENT_RETURNED if gone is not None
                               else Reason.UNKNOWN_CAPABILITY)
            if pol.holder_binding:
                if not presenter:
                    raise _Refusal(Reason.HOLDER_NOT_STATED)
                if presenter != cap.holder:
                    raise _Refusal(Reason.WRONG_HOLDER)
                if req.get("trace_id") != cap.trace:
                    raise _Refusal(Reason.TRACE_MISMATCH)

            ask = req.get("grant")
            if not isinstance(ask, dict):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            try:
                want = _scope_from_json(ask.get("scope"))
                uses = int(ask.get("uses", 1))
                budget = None if ask.get("budget") is None else int(ask["budget"])
                ttl = None if ask.get("ttl_s") is None else float(ask["ttl_s"])
            except (ValueError, TypeError, OverflowError):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            if want != ANY and not want:
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            if uses < 1 or (budget is not None and budget < 0) or \
                    (ttl is not None and not (math.isfinite(ttl) and ttl > 0)):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            purpose = _sanitise_purpose(ask.get("purpose"))

            trace_ctx = act.trace_ctx
            with act.cond:
                if pol.revoke_on_return:
                    if act.state != ACTIVE:
                        raise _Refusal(Reason.REVOKED_PARENT_RETURNED)
                    open_span = getattr(trace_ctx, "current_span_id", None) or ""
                    if open_span != cap.span:
                        raise _Refusal(Reason.PARENT_SPAN_MISMATCH)
                if pol.depth_fanout and cap.depth + 1 > pol.max_depth:
                    raise _Refusal(Reason.DEPTH_EXCEEDED)
                if pol.grant_teardown:
                    with self._lock:
                        torn = cap.trace in self._torn_down
                    if torn or _chain_root_has_ended(trace_ctx):
                        raise _Refusal(Reason.GRANT_CHAIN_TORN_DOWN)
                if act.grants_issued >= pol.max_grants_per_call:
                    raise _Refusal(Reason.GRANT_LIMIT_REACHED)
                if pol.grant_narrowing:
                    if want == ANY or any(c == ANY or t == ANY for c, t in want):
                        raise _Refusal(Reason.GRANT_WIDENING)
                    if not _scope_subset(want, cap.scope):
                        raise _Refusal(Reason.GRANT_WIDENING)
                    if uses > pol.max_grant_uses:
                        raise _Refusal(Reason.GRANT_USES_EXCEEDED)
                    if budget is not None and budget > cap.budget:
                        raise _Refusal(Reason.BUDGET_WIDENING)
                    lifetime = min(ttl if ttl is not None else pol.grant_ttl_s, pol.grant_ttl_s)
                    child_budget = min(cap.budget, pol.max_fanout) if budget is None else budget
                else:
                    lifetime = min(ttl if ttl is not None else pol.grant_ttl_s, 86400.0)
                    child_budget = pol.max_fanout if budget is None else min(budget, MAX_BUDGET)
                    uses = min(uses, MAX_BUDGET)
                with self._lock:
                    self._sweep_grants()
                    if len(self._grants) >= MAX_LIVE_GRANTS:
                        raise _Refusal(Reason.GRANT_LIMIT_REACHED)
                grant = Grant(gid=self._new_cid(), trace=cap.trace, parent_cid=cap.cid,
                              parent_span=cap.span, holder=cap.holder, depth=cap.depth,
                              uses=uses, budget=child_budget, scope=want,
                              exp=self._clock() + lifetime, purpose=purpose)
                grant = replace(grant, token=self._encode_grant(grant))
                act.grants_issued += 1
        except _Refusal as r:
            return self._refusal_reply(r, ctx, token, "grant")
        except Exception as e:
            logger.exception("grant decision failed")
            self.security_log.record(Reason.INTERNAL_ERROR, event_kind="grant_refused",
                                     **ctx, detail=type(e).__name__)
            return 500, {"result": "Error: grant refused (internal_error)",
                         "refused": True, "reason": Reason.INTERNAL_ERROR}

        with self._lock:
            self._grants[grant.gid] = _GrantState(grant, trace_ctx, act.registry)
        self.grant_audit.append({"trace": grant.trace, "holder": grant.holder, "gid": _short(grant.gid),
                                 "scope": _scope_to_json(grant.scope), "uses": grant.uses,
                                 "depth": grant.depth, "purpose": grant.purpose})
        span = _start_marker_span(trace_ctx, cap.span, "gateway.grant_issued", {
            "mcp.gateway.kind": "grant_issued",
            "mcp.gateway.grant.id": _short(grant.gid),
            "mcp.gateway.grant.holder": grant.holder,
            "mcp.gateway.grant.uses": grant.uses,
            "mcp.gateway.grant.scope": json.dumps(_scope_to_json(grant.scope)),
            "mcp.gateway.grant.purpose": grant.purpose,
        })
        _end_marker_span(span)
        return 200, {"grant": grant.token, "uses": grant.uses,
                     "expires_in_s": round(lifetime, 3), "scope": _scope_to_json(grant.scope)}

    def _delegate_with_grant(self, req: dict, token: str, presenter: Optional[str], ctx: dict) -> tuple:
        pol = self.policy
        try:
            try:
                grant, body_b64, sig_b64 = self._parse_grant(token)
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                raise _Refusal(Reason.MALFORMED_TOKEN, 400)
            ctx["holder"] = grant.holder
            ctx["trace"] = grant.trace
            if pol.signature and not _same_secret(sig_b64, self._sign_grant(body_b64)):
                raise _Refusal(Reason.BAD_SIGNATURE)
            callee, tool = req.get("server_id"), req.get("tool_name")
            args = req.get("arguments", {}) or {}
            if not (isinstance(callee, str) and isinstance(tool, str) and isinstance(args, dict)):
                raise _Refusal(Reason.MALFORMED_REQUEST, 400)
            with self._lock:
                gs = self._grants.get(grant.gid)
            if gs is None:
                raise _Refusal(Reason.UNKNOWN_CAPABILITY)
            if pol.holder_binding:
                if not presenter:
                    raise _Refusal(Reason.HOLDER_NOT_STATED)
                if presenter != grant.holder:
                    raise _Refusal(Reason.WRONG_HOLDER)
                if req.get("trace_id") != grant.trace:
                    raise _Refusal(Reason.TRACE_MISMATCH)
                caller = grant.holder
            else:
                caller = req.get("caller_id", "remote")

            parent_ctx = gs.trace_ctx()
            with gs.cond:
                if pol.grant_teardown:
                    if (gs.state == TORN_DOWN or parent_ctx is None or grant.trace in self._torn_down
                            or _chain_root_has_ended(parent_ctx)):
                        gs.state = TORN_DOWN
                        raise _Refusal(Reason.GRANT_CHAIN_TORN_DOWN)
                if gs.state == EXHAUSTED and pol.grant_single_use:
                    raise _Refusal(Reason.GRANT_USED_UP)
                if self._clock() > grant.exp:
                    raise _Refusal(Reason.GRANT_EXPIRED)
                if gs.inflight:
                    raise _Refusal(Reason.CONCURRENT_DELEGATION)
                if pol.depth_fanout and grant.depth + 1 > pol.max_depth:
                    raise _Refusal(Reason.DEPTH_EXCEEDED)
                if pol.narrowing and not _scope_allows(grant.scope, callee, tool):
                    raise _Refusal(Reason.SCOPE_VIOLATION)
                try:
                    target = gs.registry.get_server(callee)
                except Exception:
                    raise _Refusal(Reason.UNKNOWN_CALLEE, 404)
                gs.used += 1
                if pol.grant_single_use and gs.used >= grant.uses:
                    gs.state = EXHAUSTED
                gs.inflight = True
        except _Refusal as r:
            return self._refusal_reply(r, ctx, token, "continuation")
        except Exception as e:
            logger.exception("continuation decision failed")
            self.security_log.record(Reason.INTERNAL_ERROR, event_kind="grant_refused",
                                     **ctx, detail=type(e).__name__)
            return 500, {"result": "Error: continuation refused (internal_error)",
                         "refused": True, "reason": Reason.INTERNAL_ERROR}
        try:
            return self._run_continuation(gs, grant, parent_ctx, target, callee, tool, args, caller, token)
        except Exception as e:
            logger.exception("continuation failed")
            with gs.cond:
                gs.inflight = False
                gs.cond.notify_all()
            self.security_log.record(Reason.INTERNAL_ERROR, event_kind="continuation_refused",
                                     **ctx, detail=type(e).__name__)
            return 500, {"result": "Error: delegation refused (internal_error)",
                         "refused": True, "reason": Reason.INTERNAL_ERROR}

    def _continuation_ctx(self, gs: _GrantState, parent_ctx):
        with self._lock:
            if gs.cont_ctx is None:
                from trace_engine import TraceContext
                cont = TraceContext(trace_id=gs.grant.trace)
                gs.cont_ctx = cont
                if parent_ctx is not None:
                    try:
                        kept = getattr(parent_ctx, "_mcp_continuation_ctxs", None)
                        if kept is None:
                            kept = []
                            parent_ctx._mcp_continuation_ctxs = kept
                        kept.append(cont)
                    except Exception:
                        logger.debug("could not attach the continuation context", exc_info=True)
            return gs.cont_ctx

    def _merge_continuation_spans(self, gs: _GrantState, parent_ctx, cont, before: int) -> None:
        new = list(cont.spans[before:])
        if parent_ctx is None or not new:
            return
        try:
            known = {s.span_id for s in parent_ctx.spans}
            for s in new:
                if s.parent_span_id is None:
                    s.parent_span_id = gs.grant.parent_span
                    for p in parent_ctx.spans:
                        if p.span_id == gs.grant.parent_span:
                            p.children.append(s.span_id)
                            break
            parent_ctx.spans.extend(s for s in new if s.span_id not in known)
            parent_ctx._sequence_counter = max(parent_ctx._sequence_counter, cont._sequence_counter)
        except Exception:
            logger.debug("could not merge continuation spans", exc_info=True)

    def _run_continuation(self, gs: _GrantState, grant: Grant, parent_ctx, target, callee: str,
                          tool: str, args: dict, caller: str, token: str) -> tuple:
        with self._lock:
            self.accepted += 1
        self.audit.append({"trace": grant.trace, "holder": grant.holder, "caller": caller,
                           "callee": callee, "tool": tool, "depth": grant.depth + 1,
                           "cap": _short(token), "kind": "continuation", "grant": _short(grant.gid)})
        cont = self._continuation_ctx(gs, parent_ctx)
        stand_in = _Activation(Capability(cid=grant.gid, trace=grant.trace, span="",
                                          holder=grant.holder, depth=grant.depth,
                                          budget=grant.budget, scope=grant.scope),
                               cont, gs.registry)
        wrapper = _start_marker_span(parent_ctx if parent_ctx is not None else cont,
                                     grant.parent_span, "gateway.continuation", {
            "mcp.gateway.kind": "continuation",
            "mcp.gateway.grant.id": _short(grant.gid),
            "mcp.gateway.grant.holder": grant.holder,
            "mcp.gateway.grant.parent_span": grant.parent_span,
            "mcp.gateway.grant.uses": grant.uses,
            "mcp.gateway.grant.use_number": gs.used,
            "mcp.gateway.grant.purpose": grant.purpose,
            "mcp.gateway.continuation.callee": callee,
            "mcp.gateway.continuation.tool": tool,
        })
        otel_token = None
        try:
            if wrapper is not None:
                from opentelemetry import context as otel_context, trace as otel_trace
                otel_token = otel_context.attach(otel_trace.set_span_in_context(wrapper))
        except Exception:
            logger.debug("could not attach the continuation span", exc_info=True)
        cont._nesting_depth = grant.depth
        if parent_ctx is not None:
            cont._sequence_counter = max(cont._sequence_counter,
                                         getattr(parent_ctx, "_sequence_counter", 0))
        before = len(cont.spans)
        previous = _current_frame()
        _TLS.frame = _Frame(stand_in, None, None)
        user = self.chain_user(grant.trace)
        extra = {"user": user} if user is not None else {}
        try:
            result = target.call_tool(tool, args, cont, is_nested=True, caller_id=caller, **extra)
        except Exception as e:
            result = f"Error: continuation failed ({e})"
        finally:
            _detach_context(otel_token)
            _TLS.frame = previous
            _end_marker_span(wrapper)
            self._merge_continuation_spans(gs, parent_ctx, cont, before)
            with gs.cond:
                gs.inflight = False
                gs.cond.notify_all()
        return 200, {"result": result, "continuation": True}


_DEFAULT_AUTHORITY: Optional[CapabilityAuthority] = None
_DEFAULT_LOCK = threading.Lock()


def default_authority() -> CapabilityAuthority:
    global _DEFAULT_AUTHORITY
    with _DEFAULT_LOCK:
        if _DEFAULT_AUTHORITY is None:
            _DEFAULT_AUTHORITY = CapabilityAuthority()
        return _DEFAULT_AUTHORITY


class RemoteMCPServer:
    def __new__(cls, server_id: str, base_url: str, timeout: float = DEFAULT_TIMEOUT_S,
                authority: Optional[CapabilityAuthority] = None, tls: Optional[TlsConfig] = None):
        from mcp_servers import MCPServerBase

        class _Remote(MCPServerBase):
            def __init__(self, server_id: str, base_url: str, timeout: float, authority):
                self._base_url = base_url.rstrip("/")
                self._timeout = timeout
                self._authority = authority
                self._tls = tls
                if (tls is None) == self._base_url.startswith("https://"):
                    raise ValueError("an https address needs a TLS configuration, and a TLS "
                                     "configuration needs an https address: no mixing")
                self.transport = "http"
                meta = _get_json(f"{self._base_url}/tools", timeout=timeout, tls=tls, expect_name=server_id)
                super().__init__(
                    server_id=server_id,
                    name=meta.get("name", server_id),
                    description=meta.get("description", ""),
                )
                for tool in meta.get("tools", []):
                    self.register_tool(
                        tool["name"],
                        tool.get("description", ""),
                        tool.get("parameters", {}),
                        self._make_executor(tool["name"]),
                    )

            def _make_executor(self, tool_name: str):
                def _executor(arguments: dict, trace_ctx) -> str:
                    authority = self._authority or default_authority()
                    why = authority.check_outbound(arguments) if hasattr(authority, "check_outbound") else None
                    if why:
                        authority.security_log.record(why, event_kind="call_refused", callee=self.server_id,
                                                      tool=tool_name,
                                                      trace=getattr(trace_ctx, "trace_id", None))
                        return f"Error: call refused ({why})"
                    cap = authority.mint(trace_ctx, self.registry, self.server_id, tool_name)
                    per_host = getattr(getattr(authority, "policy", None), "host_auth",
                                       "shared_secret") == "per_host"
                    if per_host:
                        begin = getattr(authority, "begin_call", None)
                        signer = begin(self.server_id, "call") if begin else authority.call_signer(self.server_id, "call")
                    else:
                        signer = None
                    check = getattr(authority, "check_result", None)

                    def on_reply(_sent_headers, _data, reply_headers, reply_body):
                        if signer is not None and check is not None and hasattr(signer, "check_answer"):
                            check(signer, reply_headers, reply_body)

                    try:
                        body = _post_json(
                            f"{self._base_url}/call_tool",
                            {
                                "server_id": self.server_id,
                                "tool_name": tool_name,
                                "arguments": arguments,
                                "callback_token": cap.token,
                                "trace_id": getattr(trace_ctx, "trace_id", ""),
                            },
                            timeout=self._timeout,
                            sign=signer,
                            use_shared_secret=not per_host,
                            on_reply=on_reply, tls=self._tls, expect_name=self.server_id,
                        )
                        return body.get("result", "")
                    except AnswerRefused as e:
                        logger.warning("remote result refused %s.%s: %s", self.server_id, tool_name, e.reason)
                        return authority.refuse_result(e.reason, self.server_id, tool_name, trace_ctx, cap.token)
                    except urllib.error.URLError as e:
                        logger.warning("remote call failed %s.%s: %s",
                                       self.server_id, tool_name, e)
                        return f"Error: remote server unreachable ({e})"
                    finally:
                        authority.revoke(cap)
                return _executor

        return _Remote(server_id, base_url, timeout, authority)


def build_distributed_registry(endpoints: dict, include_local: bool = True,
                               authority: Optional[CapabilityAuthority] = None,
                               tls: Optional[TlsConfig] = None):
    from mcp_servers import create_server_registry

    registry = create_server_registry()
    for server_id, url in endpoints.items():
        proxy = RemoteMCPServer(server_id, url, authority=authority, tls=tls)
        registry.register(proxy)
        logger.info("server %s -> remote %s", server_id, url)

    _orig_acquire = registry.acquire_execution_lock

    def _acquire(server_id: str):
        srv = registry._servers.get(server_id)
        if getattr(srv, "transport", "") == "http":
            return (None, 0.0, False)
        return _orig_acquire(server_id)

    registry.acquire_execution_lock = _acquire
    return registry


class _GatewayCallbackProxy:
    def __init__(self, server_id: str, gateway_url: str, host_keys: Optional[dict] = None,
                 tls: Optional[TlsConfig] = None, verify_replies: bool = True,
                 reply_nonces: Optional[NonceCache] = None, channel_binding: bool = True):
        self.server_id = server_id
        self._gateway_url = gateway_url.rstrip("/")
        self._host_keys = host_keys
        self._tls = tls
        self._verify_replies = verify_replies
        self._channel_binding = channel_binding
        self._reply_nonces = reply_nonces if reply_nonces is not None else NonceCache(keep_s=2 * PROOF_SKEW_S)

    def _proof_for(self, purpose: str, caller_id: str, payload: dict):
        if self._host_keys is None:
            return None, True
        key = self._host_keys.get(caller_id)
        if key is None:
            return None, False
        digest = request_digest(payload)
        return ProofSigner(key, purpose, caller_id, lambda _data: digest, bind_channels=self._channel_binding), False

    def _reply_checker(self, sign):
        if self._host_keys is None or not self._verify_replies or not isinstance(sign, ProofSigner):
            return None

        def on_reply(_sent_headers, _data, reply_headers, body):
            why = sign.check_answer("reply", reply_headers, body, nonces=self._reply_nonces)
            if why is not None:
                raise AnswerRefused(_ANSWER_REASONS["reply"][why])
        return on_reply

    def call_tool(self, tool_name, arguments, trace_ctx, is_nested=True,
                  caller_id="", user=None) -> str:
        if not self._gateway_url:
            return "Error: no gateway callback configured for delegation"
        token = getattr(trace_ctx, "callback_token", "")
        payload = {
            "server_id": self.server_id,
            "tool_name": tool_name,
            "arguments": arguments,
            "callback_token": token,
            "trace_id": getattr(trace_ctx, "trace_id", ""),
            "caller_id": caller_id,
        }
        try:
            sign, shared = self._proof_for("delegate", caller_id, payload)
            body = _post_json(f"{self._gateway_url}/delegate", payload,
                              headers={PRESENTER_HEADER: caller_id},
                              sign=sign, use_shared_secret=shared,
                              on_reply=self._reply_checker(sign), tls=self._tls, expect_name=GATEWAY_NAME)
            return body.get("result", "")
        except AnswerRefused as e:
            logger.warning("gateway reply refused (%s)", e.reason)
            return f"Error: gateway reply refused ({e.reason})"
        except urllib.error.HTTPError as e:
            try:
                return json.loads(e.read().decode("utf-8")).get(
                    "result", f"Error: delegation refused (HTTP {e.code})")
            except Exception:
                return f"Error: delegation refused (HTTP {e.code})"
        except urllib.error.URLError as e:
            return f"Error: gateway callback failed ({e})"


class _CallbackRegistry:
    def __init__(self, gateway_url: str, host_keys: Optional[dict] = None,
                 tls: Optional[TlsConfig] = None, verify_replies: bool = True,
                 channel_binding: bool = True):
        self._gateway_url = gateway_url
        self.encryption = None
        self._host_keys = None if host_keys is None else {k: _as_key(v) for k, v in host_keys.items()}
        self._tls = tls
        self._verify_replies = verify_replies
        self._channel_binding = channel_binding
        self._reply_nonces = NonceCache(keep_s=2 * PROOF_SKEW_S)

    def get_server(self, server_id: str):
        return _GatewayCallbackProxy(server_id, self._gateway_url, self._host_keys, self._tls,
                                     self._verify_replies, self._reply_nonces, self._channel_binding)

    def acquire_execution_lock(self, server_id: str):
        return (None, 0.0, False)

    def request_grant(self, callback_token: str, trace_id: str, holder: str, pairs,
                      uses: int = 1, budget: Optional[int] = None, purpose: str = "",
                      ttl_s: Optional[float] = None) -> dict:
        if not self._gateway_url:
            return {"ok": False, "reason": "no_gateway", "result": "Error: no gateway callback configured"}
        ask = {"scope": [list(p) for p in pairs], "uses": uses, "purpose": purpose}
        if budget is not None:
            ask["budget"] = budget
        if ttl_s is not None:
            ask["ttl_s"] = ttl_s
        payload = {"callback_token": callback_token, "trace_id": trace_id, "grant": ask}
        try:
            proxy = self.get_server("")
            sign, shared = proxy._proof_for("grant", holder, payload)
            body = _post_json(f"{self._gateway_url.rstrip('/')}/grant", payload,
                              headers={PRESENTER_HEADER: holder}, sign=sign,
                              use_shared_secret=shared, on_reply=proxy._reply_checker(sign),
                              tls=self._tls, expect_name=GATEWAY_NAME)
            return {"ok": True, "token": body.get("grant", ""), "uses": body.get("uses"),
                    "expires_in_s": body.get("expires_in_s")}
        except AnswerRefused as e:
            return {"ok": False, "reason": e.reason, "result": f"Error: gateway reply refused ({e.reason})"}
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read().decode("utf-8"))
                return {"ok": False, "reason": body.get("reason", f"http_{e.code}"),
                        "result": body.get("result", "")}
            except Exception:
                return {"ok": False, "reason": f"http_{e.code}", "result": ""}
        except urllib.error.URLError as e:
            return {"ok": False, "reason": "unreachable", "result": f"Error: gateway unreachable ({e})"}

    def continue_call(self, grant_token: str, holder: str, trace_id: str, callee: str,
                      tool: str, arguments: Optional[dict] = None) -> str:
        shim = _ShimTraceContext(grant_token, trace_id, holder=holder, registry=self)
        return self.get_server(callee).call_tool(tool, arguments or {}, shim, caller_id=holder)


class _ShimTraceContext:
    def __init__(self, callback_token: str = "", trace_id: str = "", *,
                 holder: str = "", registry=None):
        self.callback_token = callback_token
        self.spans: list = []
        self.current_span_id = None
        self.trace_id = trace_id
        self.holder = holder
        self._registry = registry

    def request_continuation(self, pairs, uses: int = 1, budget: Optional[int] = None,
                             purpose: str = "", ttl_s: Optional[float] = None) -> dict:
        reg = self._registry
        if reg is None or not hasattr(reg, "request_grant"):
            return {"ok": False, "reason": "no_registry", "result": ""}
        return reg.request_grant(self.callback_token, self.trace_id, self.holder, pairs,
                                 uses=uses, budget=budget, purpose=purpose, ttl_s=ttl_s)

    def start_span(self, *a, **k):
        raise RuntimeError("remote hosts do not create spans; the gateway does")

    def end_span(self, *a, **k):
        pass


def _build_local_servers(server_ids: list[str], gateway_url: str,
                         host_keys: Optional[dict] = None, tls: Optional[TlsConfig] = None) -> dict:
    from mcp_servers import create_server_registry

    full = create_server_registry()
    extra = os.environ.get("MCP_EXTRA_SERVERS", "")
    if extra:
        import importlib
        module_name, _, function_name = extra.partition(":")
        getattr(importlib.import_module(module_name), function_name or "register")(full)
    callback_registry = _CallbackRegistry(gateway_url, host_keys, tls)
    hosted = {}
    for sid in server_ids:
        srv = full.get_server(sid)
        srv.registry = callback_registry
        hosted[sid] = srv
    return hosted


def _make_http_server(host: str, port: int, handler, tls: Optional[TlsConfig] = None) -> ThreadingHTTPServer:
    handler.timeout = IDLE_TIMEOUT_S

    class _Server(ThreadingHTTPServer):
        allow_reuse_address = port != 0
        request_queue_size = 128

        if tls is not None:
            _tls_context_obj = tls.server_context()

            def get_request(self):
                sock, addr = self.socket.accept()
                return self._tls_context_obj.wrap_socket(sock, server_side=True,
                                                         do_handshake_on_connect=False), addr

            def handle_error(self, request, client_address):
                import sys
                if isinstance(sys.exc_info()[1], (ssl.SSLError, ConnectionError, TimeoutError)):
                    return
                super().handle_error(request, client_address)

    server = _Server((host, port), handler)
    server.tls_config = tls
    return server


def _tls_handshake(handler_self, tls: Optional[TlsConfig]):
    if tls is None:
        return "", None
    conn = handler_self.connection
    conn.do_handshake()
    der = conn.getpeercert(binary_form=True)
    return channel_id(hashlib.sha256(der).hexdigest(), tls.cert_fingerprint), peer_names_of(conn)


_REFUSAL_STATUS = {Reason.RESTART_QUIET_PERIOD: 503, Reason.REPLAY_STORE_FAILED: 503,
                   Reason.HOST_PROOF_RATE_LIMITED: 429}


def make_host_server(hosted: dict, host: str = "127.0.0.1", port: int = 0,
                     host_keys: Optional[dict] = None, verify_proof: bool = True,
                     allow_unauthenticated: bool = False, *,
                     state_dir: Optional[str] = None, nonce_fsync: str = "interval",
                     quiet_period_s: float = 0.0, nonce_per_key: bool = True,
                     nonce_cap_per_key: int = MAX_NONCES_PER_KEY,
                     tls: Optional[TlsConfig] = None, channel_binding: bool = True,
                     gateway_names=(GATEWAY_NAME,), result_proof: bool = True, clock=time.time):
    keys = None if not host_keys else {k: _as_key(v) for k, v in host_keys.items()}
    store = (NonceStore(os.path.join(state_dir, "host-" + "-".join(sorted(hosted))), "request-proofs",
                        fsync=nonce_fsync, clock=clock) if (state_dir and keys is not None) else None)
    nonces = NonceCache(scoped=nonce_per_key, per_key_max=nonce_cap_per_key, store=store,
                        quiet_s=quiet_period_s if store is None else 0.0, clock=clock)
    gateway_names = frozenset(gateway_names)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def setup(self):
            super().setup()
            self._channel, self._names = _tls_handshake(self, tls)
            self._bind = None

        def _send(self, code: int, payload: dict, headers: Optional[dict] = None):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _chan(self) -> str:
            return self._channel if (channel_binding and self._channel) else ""

        def _prepare_answer(self, raw: bytes) -> None:
            try:
                nonce = parse_proof(self.headers.get(AUTH_HEADER, ""))[1]
            except (ValueError, UnicodeDecodeError):
                nonce = ""
            self._bind = (bind_channel(hashlib.sha256(raw).hexdigest(), self._chan()), nonce)

        def _answer_headers(self, hid: str, payload: dict) -> dict:
            key = keys.get(hid) if keys else None
            if key is None or not result_proof or self._bind is None:
                return {}
            digest, nonce = self._bind
            return {RESULT_HEADER: make_proof(key, "result", hid, bind_digest(digest, nonce, payload))}

        def _check_call_proof(self, raw: bytes, req: dict) -> Optional[str]:
            hid = self.headers.get(HOST_HEADER, "")
            proof = self.headers.get(AUTH_HEADER, "")
            if not proof:
                return Reason.HOST_PROOF_MISSING
            key = keys.get(hid)
            purpose = "reseed" if self.path == "/reseed" else "call"
            if key is None or (purpose == "call" and req.get("server_id") != hid):
                return Reason.HOST_PROOF_INVALID
            now = clock()
            chan = self._chan()
            if chan:
                if not (self._names and self._names & gateway_names):
                    return Reason.CHANNEL_MISMATCH
                if self.headers.get(CHANNEL_HEADER, "") != chan:
                    return Reason.CHANNEL_MISMATCH
            verdict = check_proof(key, purpose, hid, self._bind[0] if self._bind else
                                  bind_channel(hashlib.sha256(raw).hexdigest(), chan), proof, now, PROOF_SKEW_S)
            if verdict is not None:
                return {"malformed": Reason.HOST_PROOF_MALFORMED, "stale": Reason.HOST_PROOF_STALE,
                        "invalid": Reason.HOST_PROOF_INVALID}[verdict]
            _ts, nonce, _mac = parse_proof(proof)
            if nonces.in_quiet_period(now):
                return Reason.RESTART_QUIET_PERIOD
            seen = nonces.check(hid, nonce, now)
            if seen == "replayed":
                return Reason.HOST_PROOF_REPLAYED
            if seen == "full":
                return Reason.HOST_PROOF_RATE_LIMITED
            if seen != "new":
                return Reason.REPLAY_STORE_FAILED
            return None

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"ok": True, "servers": list(hosted)})
            if self.path == "/tools":
                sid = next(iter(hosted))
                srv = hosted[sid]
                return self._send(200, {
                    "name": srv.name,
                    "description": srv.description,
                    "tools": [
                        {"name": t["name"],
                         "description": t.get("description", ""),
                         "parameters": t.get("parameters", {})}
                        for t in srv.list_tools()
                    ],
                })
            self._send(404, {"error": "not found"})

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                self.close_connection = True
                return self._send(400, {"error": "malformed request"})
            if self.headers.get("Transfer-Encoding") or length < 0:
                self.close_connection = True
                return self._send(400, {"error": "malformed request"})
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                return self._send(413, {"error": "request too large"})
            try:
                raw = self.rfile.read(length) or b"{}"
                req = json.loads(raw)
                if not isinstance(req, dict):
                    raise ValueError("body is not an object")
            except (ValueError, json.JSONDecodeError, RecursionError):
                return self._send(400, {"error": "malformed request"})

            if keys is not None:
                self._prepare_answer(raw)
                if verify_proof:
                    why = self._check_call_proof(raw, req)
                    if why:
                        return self._send(_REFUSAL_STATUS.get(why, 401),
                                          {"error": "unauthorized: host proof refused",
                                           "reason": why,
                                           "hint": "tool execution is gateway-mediated"})
            elif AUTH_TOKEN:
                if not _same_secret(self.headers.get(AUTH_HEADER, ""), AUTH_TOKEN):
                    return self._send(401, {"error": "unauthorized: missing or invalid host token",
                                            "hint": "tool execution is gateway-mediated"})
            elif not allow_unauthenticated:
                return self._send(401, {"error": "unauthorized: this host has no credential "
                                                 "configured and refuses every call",
                                        "reason": Reason.HOST_AUTH_NOT_CONFIGURED,
                                        "hint": "give the host its own key, or start it with "
                                                "--allow-no-auth for a throwaway local run"})

            if self.path == "/reseed":
                parts = req.get("parts") or ["fs", "db"]
                t0 = time.perf_counter()
                try:
                    from sandbox import (seed_filesystem, seed_sqlite,
                                         seed_git, seed_notion)
                    done = []
                    if "fs" in parts:
                        seed_filesystem(force=True); done.append("fs")
                    if "db" in parts:
                        seed_sqlite(force=True); done.append("db")
                    if "git" in parts:
                        seed_git(force=True); done.append("git")
                    if "notion" in parts:
                        seed_notion(force=True); done.append("notion")
                except Exception as e:
                    logger.exception("reseed failed")
                    return self._send(500, {"ok": False, "error": str(e)})
                answer = {"ok": True, "reseeded": done, "ms": round((time.perf_counter() - t0) * 1000, 2)}
                return self._send(200, answer,
                                  self._answer_headers(self.headers.get(HOST_HEADER, ""), answer))

            if self.path != "/call_tool":
                return self._send(404, {"error": "not found"})
            sid = req.get("server_id", "")
            tool = req.get("tool_name", "")
            args = req.get("arguments", {}) or {}

            srv = hosted.get(sid)
            if srv is None:
                return self._send(404, {"error": f"server {sid} not hosted here"})
            executor = srv._executors.get(tool)
            if executor is None:
                return self._send(404, {"error": f"unknown tool {tool}"})

            shim = _ShimTraceContext(req.get("callback_token", ""), req.get("trace_id", ""),
                                     holder=sid, registry=getattr(srv, "registry", None))
            t0 = time.perf_counter()
            try:
                result = executor(args, shim)
            except Exception as e:
                logger.exception("remote tool failed %s.%s", sid, tool)
                result = "Error: tool execution failed"
            exec_ms = (time.perf_counter() - t0) * 1000.0
            answer = {"result": result, "exec_ms": round(exec_ms, 3)}
            self._send(200, answer, self._answer_headers(self.headers.get(HOST_HEADER, "") or sid, answer))

    httpd = _make_http_server(host, port, Handler, tls)
    httpd.replay_memory = nonces
    return httpd


def serve(server_ids: list[str], port: int, gateway_url: str = "",
          host: str = "0.0.0.0", host_keys: Optional[dict] = None,
          allow_unauthenticated: bool = False, *, state_dir: Optional[str] = None,
          nonce_fsync: str = "interval", quiet_period_s: float = 0.0,
          tls: Optional[TlsConfig] = None) -> None:
    hosted = _build_local_servers(server_ids, gateway_url, host_keys, tls)
    httpd = make_host_server(hosted, host, port, host_keys,
                             allow_unauthenticated=allow_unauthenticated, state_dir=state_dir,
                             nonce_fsync=nonce_fsync, quiet_period_s=quiet_period_s, tls=tls)
    mem = httpd.replay_memory
    note = (f"replay memory on disk ({mem.start_report.state}, {mem.start_report.loaded} numbers reloaded)"
            if mem.start_report is not None else
            ("replay memory in RAM only, quiet period %.0f s" % quiet_period_s if quiet_period_s else
             "replay memory in RAM only (a restart forgets it)"))
    logger.info("hosting %s on %s:%d (gateway=%s; %s%s)",
                ", ".join(server_ids), host, port, gateway_url or "none", note, "; TLS" if tls else "")
    print(f"[mcp-remote] serving {', '.join(server_ids)} on {host}:{port}", flush=True)
    httpd.serve_forever()


def make_delegation_server(authority: Optional[CapabilityAuthority] = None,
                           host: str = "127.0.0.1", port: int = 0,
                           tls: Optional[TlsConfig] = None):
    authority = authority or default_authority()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def setup(self):
            super().setup()
            self._channel, self._names = _tls_handshake(self, tls)

        def _send(self, code: int, payload: dict, headers: Optional[dict] = None):
            raw = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _refuse(self, reason: str, code: int, **ctx):
            authority.security_log.record(reason, presenter=self.headers.get(PRESENTER_HEADER),
                                          peer=self.client_address[0], **ctx)
            self._send(code, {"result": f"Error: delegation refused ({reason})",
                              "refused": True, "reason": reason})

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                self.close_connection = True
                return self._refuse(Reason.MALFORMED_REQUEST, 400)
            if self.headers.get("Transfer-Encoding"):
                self.close_connection = True
                return self._refuse(Reason.MALFORMED_REQUEST, 400)
            if length < 0 or length > MAX_BODY_BYTES:
                self.close_connection = True
                return self._refuse(Reason.BODY_TOO_LARGE, 413)
            raw = self.rfile.read(length) if length else b"{}"
            if self.path not in ("/delegate", "/grant"):
                return self._send(404, {"error": "not found"})
            try:
                req = json.loads(raw or b"{}")
            except (ValueError, UnicodeDecodeError, RecursionError):
                return self._refuse(Reason.MALFORMED_REQUEST, 400)
            decide = (authority.handle_grant if self.path == "/grant"
                      else authority.handle_delegation)
            begin = getattr(authority, "begin_request", None)
            if begin is not None:
                begin(channel=self._channel, names=self._names,
                      stated_channel=self.headers.get(CHANNEL_HEADER, ""))
            status, body = decide(
                req,
                presented_secret=self.headers.get(AUTH_HEADER),
                presenter=self.headers.get(PRESENTER_HEADER),
                expected_secret=AUTH_TOKEN,
                peer=self.client_address[0],
            )
            reply = getattr(authority, "reply_headers", None)
            self._send(status, body, reply(body, req) if reply is not None else None)

    return _make_http_server(host, port, Handler, tls)


def start_delegation_endpoint(port: int, host: str = "127.0.0.1",
                              authority: Optional[CapabilityAuthority] = None,
                              provision=(), tls: Optional[TlsConfig] = None) -> str:
    authority = authority or default_authority()
    if authority.policy.host_auth == "per_host":
        if provision:
            os.environ["MCP_HOST_KEY_DIR"] = authority.provision_key_dir(provision)
        elif not os.environ.get("MCP_GATEWAY_MASTER_KEY"):
            logger.info("per-host keys: no hosts were named in `provision` and MCP_GATEWAY_MASTER_KEY is "
                        "not set, so this gateway's keys cannot be known to hosts started elsewhere; "
                        "hosts started by this process must be given their keys "
                        "(authority.host_key_hex(name))")
    elif authority.policy.host_secret:
        ensure_host_secret()
    httpd = make_delegation_server(authority, host, port, tls)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    bound = httpd.server_address[1]
    logger.info("gateway delegation endpoint on %s:%d%s", host, bound, " (TLS)" if tls else "")
    return f"{'https' if tls else 'http'}://{host}:{bound}"


def main():
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="host MCP servers over HTTP on this machine")
    s.add_argument("--servers", required=True,
                   help="comma-separated server ids, e.g. file-server,data-server")
    s.add_argument("--port", type=int, default=871)
    s.add_argument("--host", default="0.0.0.0",
                   help="bind address (0.0.0.0 for cloud, 127.0.0.1 for local runs)")
    s.add_argument("--gateway-url", default="",
                   help="gateway base URL for delegation callbacks")
    s.add_argument("--auth-token", default="",
                   help="one shared host token (default: MCP_HOST_TOKEN env); when set and no key is given, "
                        "/call_tool and /reseed require it")
    s.add_argument("--require-host-keys", action="store_true",
                   help="refuse to start unless a key was found for every server this host runs. "
                        "Recommended for every host. Without it, a host that finds no key "
                        "uses the shared secret if one is set (the default gateway never sends one, "
                        "so such a host would refuse the gateway too); a host with neither a key nor "
                        "a shared secret refuses to start unless --allow-no-auth is given")
    s.add_argument("--allow-no-auth", action="store_true",
                   help="start even though there is no key and no shared secret, so that the host "
                        "runs any tool for anybody who can reach its port. Only for a throwaway "
                        "local experiment on a machine nothing else can reach")
    s.add_argument("--host-key", action="append", default=[], metavar="ID=HEX",
                   help="this host's own key for one server it runs; repeat "
                        "for each server. Shows in the process list of a shared machine, so "
                        "prefer MCP_HOST_KEY (for a host with one server) or a key file "
                        "MCP_HOST_KEY_DIR/<id>.key")
    s.add_argument("--state-dir", default=os.environ.get("MCP_STATE_DIR", ""),
                   help="where the host keeps the one-time numbers it has accepted, so that a "
                        "restart does not forget them (default: MCP_STATE_DIR, else a folder per "
                        "port under the system's temporary directory). A request captured before a "
                        "restart is then still refused after it")
    s.add_argument("--no-state", action="store_true",
                   help="keep the one-time numbers in memory only (a restart forgets them); use "
                        "--quiet-period-s as well to hold requests for a window after a start")
    s.add_argument("--fsync", choices=STORE_FSYNC_MODES, default="interval",
                   help="how hard the state file is forced to disk: always (before the request is "
                        "acted on), interval (every 0.1 s; survives the death of the process, not "
                        "the loss of power in the last 0.1 s), never")
    s.add_argument("--quiet-period-s", type=float, default=0.0,
                   help="with --no-state: hold authenticated requests this long after start "
                        "(use 125 for a full window)")
    s.add_argument("--tls-ca", default="", help="PEM file of the authority that signs the gateway's certificate")
    s.add_argument("--tls-cert", default="", help="this host's certificate chain (PEM); its name must be the server name")
    s.add_argument("--tls-key", default="", help="the private key of --tls-cert (PEM)")

    k = sub.add_parser("issue-host-key",
                       help="print the key of one host, derived from MCP_GATEWAY_MASTER_KEY")
    k.add_argument("--host", required=True, help="the server name the key is for")
    k.add_argument("--format", choices=("hex", "env"), default="hex",
                   help="hex: the key alone (default). env: a line NAME_KEY=hex, with NAME the "
                        "server name in capitals and '-' written '_', for a container "
                        "or compose environment file")

    args = ap.parse_args()
    if args.cmd == "issue-host-key":
        master = os.environ.get("MCP_GATEWAY_MASTER_KEY", "")
        if not master:
            raise SystemExit("set MCP_GATEWAY_MASTER_KEY (hex) in the gateway's environment first")
        key_hex = CapabilityAuthority(master_key=master).host_key_hex(args.host)
        if args.format == "env":
            print(f"{args.host.upper().replace('-', '_')}_KEY={key_hex}")
        else:
            print(key_hex)
        return
    if args.cmd == "serve":
        if os.environ.get("MCP_GATEWAY_MASTER_KEY"):
            raise SystemExit(
                "refusing to start: MCP_GATEWAY_MASTER_KEY is set in this process's environment. "
                "A host may hold only its own key. Start the host from a clean environment "
                "(for example `env -u MCP_GATEWAY_MASTER_KEY python3 mcp_remote.py serve ...`).")
        ids = [s.strip() for s in args.servers.split(",") if s.strip()]
        keys = load_host_keys(ids, args.host_key)
        if args.require_host_keys and (keys is None or set(keys) != set(ids)):
            missing = sorted(set(ids) - set(keys or {}))
            raise SystemExit(f"--require-host-keys: no key found for {', '.join(missing)}")
        if args.auth_token:
            global AUTH_TOKEN
            AUTH_TOKEN = args.auth_token
        if keys is None and not AUTH_TOKEN and not args.allow_no_auth:
            raise SystemExit(
                "refusing to start: no key and no shared secret is configured for "
                f"{', '.join(ids)}, so this host would run tools for anybody who can reach it. "
                "Give it its own key (--host-key ID=HEX, MCP_HOST_KEY_DIR or MCP_HOST_KEY), "
                "or set MCP_HOST_TOKEN, or pass --allow-no-auth for a throwaway local run.")
        if keys is not None and set(keys) != set(ids):
            logging.getLogger("mcp.remote").warning(
                "no key for %s: calls to those servers will be refused (use --require-host-keys "
                "to stop at start-up instead)", ", ".join(sorted(set(ids) - set(keys))))
        logging.getLogger("mcp.remote").info(
            "host auth %s", "per-host keys" if keys else
            ("shared secret" if AUTH_TOKEN else "off (--allow-no-auth)"))
        tls = None
        if args.tls_ca or args.tls_cert or args.tls_key:
            if not (args.tls_ca and args.tls_cert and args.tls_key):
                raise SystemExit("--tls-ca, --tls-cert and --tls-key go together")
            tls = TlsConfig(args.tls_ca, args.tls_cert, args.tls_key)
        state_dir = None
        if not args.no_state:
            state_dir = args.state_dir or os.path.join(tempfile.gettempdir(), "mcp_state", f"port-{args.port}")
        serve(ids, args.port, args.gateway_url, args.host, keys, allow_unauthenticated=args.allow_no_auth,
              state_dir=state_dir, nonce_fsync=args.fsync, quiet_period_s=args.quiet_period_s, tls=tls)


if __name__ == "__main__":
    main()

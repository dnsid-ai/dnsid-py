"""RFC 9449 proofs with explicit keys, request purposes and caller-owned trust."""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal
from urllib.parse import urlsplit
from urllib.request import parse_http_list

import httpx

from ._crypto import compute_thumbprint, verify_signature
from ._utils import APPLICATION_JOSE_ALGS, b64url_encode
from ._verification_budget import remaining_seconds, verification_operation
from .enums import VerificationCode
from .exceptions import VerificationError
from .interfaces import KeyProvider
from .jose import _b64url_decode_json, _compact_parts, _decode_segment

Purpose = Literal["standalone", "token-endpoint", "protected-resource"]
Fields = Mapping[str, Any]
Check = bool | float
_TOKEN = re.compile(r"[a-zA-Z0-9._~+/-]+=*")
_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_SLOTS = threading.BoundedSemaphore(64)


def _require(ok: object, reason: str) -> None:
    if not ok:
        raise VerificationError(VerificationCode.RECORD_INVALID, f"DPoP: {reason}")


def _number(value: Any) -> bool:
    try:
        return type(value) in (float, int) and math.isfinite(value)
    except OverflowError:
        return False


@dataclass(frozen=True, slots=True, repr=False)
class DPoPProof:
    """Read-only protected header, claims and original embedded public key."""

    header: Fields
    claims: Fields
    jwk: Fields


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedDPoPProof(DPoPProof):
    """Proof of possession and SHA-256 key thumbprint, not an authorization decision."""

    jkt: str


@dataclass(frozen=True, slots=True, repr=False)
class DPoPRequest(VerifiedDPoPProof):
    """Signed proof and trusted request context for checks before replay commitment."""

    method: str
    uri: str
    purpose: Purpose
    headers: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class DPoPTokenEvidence:
    """Authenticated cnf.jkt and exclusive Unix expiry for the exact validated access token."""

    jkt: str
    valid_until: float


@dataclass(frozen=True, slots=True)
class DPoPPolicy:
    """Local limits and checks. Callbacks return True or an exclusive Unix deadline.

    Defaults: ES256 and EdDSA, 120 seconds maximum age, 30 seconds future
    skew, 5 seconds replay grace, 8192 proof bytes and 128 UTF-8 jti bytes.
    The before check sees untrusted data on both creation and receipt. The after
    check must finish all trust and content checks before replay insertion.
    Set raw_path to preserve dot segments and percent escapes byte for byte.
    Extension allowlists apply to creation; use before_signature for closed schemas.
    """

    algorithms: tuple[str, ...] = ("ES256", "EdDSA")
    max_age_seconds: float = 120
    future_skew_seconds: float = 30
    replay_grace_seconds: float = 5
    max_proof_bytes: int = 8192
    max_jti_bytes: int = 128
    raw_path: bool = False
    allowed_headers: tuple[str, ...] = ()
    allowed_claims: tuple[str, ...] = ()
    before_signature: Callable[[DPoPProof], Check] | None = None
    after_signature: Callable[[DPoPRequest], Check] | None = None
    replay_key: Callable[[DPoPRequest], str] | None = None

    def __post_init__(self) -> None:
        """Validate and snapshot the caller's lists."""
        for name in ("algorithms", "allowed_headers", "allowed_claims"):
            values = getattr(self, name)
            _require(isinstance(values, (list, tuple)), "invalid policy list")
            values = tuple(values)
            _require(
                all(isinstance(v, str) and v for v in values) and len(set(values)) == len(values),
                "invalid policy names",
            )
            object.__setattr__(self, name, values)
        _require(
            self.algorithms and set(self.algorithms) <= APPLICATION_JOSE_ALGS, "invalid algorithms"
        )
        _require(
            all(
                _number(n) and n >= 0
                for n in (self.max_age_seconds, self.future_skew_seconds, self.replay_grace_seconds)
            )
            and self.max_age_seconds > 0,
            "invalid time limits",
        )
        _require(
            type(self.max_proof_bytes) is int
            and 0 < self.max_proof_bytes <= 1048576
            and type(self.max_jti_bytes) is int
            and self.max_jti_bytes > 0,
            "invalid size limits",
        )
        _require(
            type(self.raw_path) is bool
            and all(
                fn is None or callable(fn)
                for fn in (self.before_signature, self.after_signature, self.replay_key)
            ),
            "invalid policy",
        )


def _target(uri: str, raw: bool) -> str:
    _require(
        isinstance(uri, str) and len(uri) <= 65536 and not re.search(r"[^!-~]|\\", uri),
        "invalid URI",
    )
    try:
        url = urlsplit(uri)
        port = url.port
    except ValueError:
        raise VerificationError(VerificationCode.RECORD_INVALID, "DPoP: invalid URI") from None
    _require(
        url.scheme == "https"
        and url.hostname
        and re.fullmatch(r"(?:[a-zA-Z0-9._-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]+)?", url.netloc),
        "expected absolute HTTPS URI without userinfo",
    )
    host = f"[{url.hostname}]" if ":" in str(url.hostname) else url.hostname
    origin = f"https://{host}" + ("" if port in (443, None) else f":{port}")
    path = url.path or "/"
    _require(
        not re.search(r"[^a-zA-Z0-9.!$&'()*+,;=:@%~/_-]|%(?![a-fA-F0-9]{2})", path), "invalid path"
    )
    if raw:
        return origin + path

    def escape(match: re.Match[str]) -> str:
        char = chr(int(match[0][1:], 16))
        return char if re.fullmatch(r"[a-zA-Z0-9._~-]", char) else match[0].upper()

    path = re.sub(r"%..", escape, path)
    parts: list[str] = []
    for part in path[1:].split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part != ".":
            parts.append(part)
    if path.endswith(("/.", "/..")):
        parts.append("")
    return origin + "/" + "/".join(parts)


def _configure(purpose: Purpose, method: str, uri: str, policy: DPoPPolicy) -> str:
    _require(purpose in ("standalone", "token-endpoint", "protected-resource"), "invalid purpose")
    _require(isinstance(method, str) and _METHOD.fullmatch(method), "invalid method")
    _require(isinstance(policy, DPoPPolicy), "invalid policy")
    return _target(uri, policy.raw_path)


def _nonce(value: str) -> str:
    _require(
        isinstance(value, str)
        and len(value) <= 1024
        and re.fullmatch(r"[\x21\x23-\x2b\x2d-\x5b\x5d-\x7e]+", value),
        "invalid nonce",
    )
    return value


def read_dpop_nonce(headers: httpx.Headers) -> str | None:
    """Read one challenge or success nonce, rejecting repeated or combined fields."""
    values = headers.get_list("DPoP-Nonce")
    _require(len(values) <= 1, "multiple nonces")
    return _nonce(values[0]) if values else None


def _validate_token(token: str) -> None:
    _require(
        isinstance(token, str) and len(token) <= 1048576 and _TOKEN.fullmatch(token),
        "invalid access token",
    )


def _ath(token: str) -> str:
    _validate_token(token)
    return b64url_encode(hashlib.sha256(token.encode("ascii")).digest())


def _public(key: Any, policy: DPoPPolicy) -> tuple[str, dict[str, Any]]:
    _require(
        isinstance(key, dict)
        and not set(key).intersection(("d", "p", "q", "dp", "dq", "qi", "oth", "k", "n", "e")),
        "invalid public key",
    )
    ec = key.get("kty") == "EC" and key.get("crv") == "P-256"
    _require(
        ec or (key.get("kty") == "OKP" and key.get("crv") == "Ed25519" and "y" not in key),
        "unsupported key",
    )
    alg = "ES256" if ec else "EdDSA"
    _require(
        alg in policy.algorithms
        and key.get("alg", alg) == alg
        and key.get("use", "sig") == "sig"
        and isinstance(key.get("kid", ""), str)
        and key.get("key_ops", ["verify"]) == ["verify"],
        "incompatible key",
    )
    public = {"kty": key["kty"], "crv": key["crv"]}
    for name in ("x", "y") if ec else ("x",):
        value = key.get(name)
        _require(
            isinstance(value, str) and len(value) == 43 and len(_decode_segment(value)) == 32,
            "invalid coordinate",
        )
        public[name] = value
    return alg, public


def _freeze(value: Any, depth: int = 0) -> Any:
    _require(depth < 64, "excessive nesting")
    if isinstance(value, dict):
        return MappingProxyType(
            {_freeze(k, depth + 1): _freeze(v, depth + 1) for k, v in value.items()}
        )
    if isinstance(value, list):
        return tuple(_freeze(v, depth + 1) for v in value)
    if isinstance(value, str):
        _require(not re.search(r"[\ud800-\udfff]", value), "invalid Unicode")
    if isinstance(value, float):
        _require(math.isfinite(value), "nonfinite JSON number")
    return value


def _deadline(result: Check) -> float:
    remaining_seconds()
    if result is True:
        return math.inf
    _require(_number(result) and result > time.time(), "check failed or expired")
    return result


def _inspect(
    head: str, body: str, purpose: Purpose, policy: DPoPPolicy
) -> tuple[DPoPProof, dict[str, Any], float]:
    try:
        header, claims = _b64url_decode_json(head), _b64url_decode_json(body)
    except RecursionError:
        raise VerificationError(
            VerificationCode.RECORD_INVALID, "DPoP: excessive nesting"
        ) from None
    alg, key = _public(header.get("jwk"), policy)
    _require(
        header.get("typ") == "dpop+jwt"
        and header.get("alg") == alg
        and isinstance(header.get("kid", ""), str)
        and not {"crit", "b64"}.intersection(header),
        "invalid protected header",
    )
    frozen = _freeze(header)
    proof = DPoPProof(frozen, _freeze(claims), frozen["jwk"])
    _require(
        all(isinstance(claims.get(k), str) and claims[k] for k in ("htm", "htu", "jti"))
        and len(claims["jti"].encode()) <= policy.max_jti_bytes
        and _number(claims.get("iat")),
        "invalid claims",
    )
    _require(
        isinstance(claims.get("ath"), str)
        if purpose == "protected-resource"
        else "ath" not in claims,
        "missing or unexpected ath",
    )
    if "nonce" in claims:
        _nonce(claims["nonce"])
    until = math.inf
    if policy.before_signature is not None:
        until = _deadline(policy.before_signature(proof))
    return proof, key, until


def _fresh(iat: float, policy: DPoPPolicy, until: float) -> None:
    remaining_seconds()
    now = time.time()
    _require(
        now - policy.max_age_seconds <= iat <= now + policy.future_skew_seconds and now < until,
        "stale proof or evidence",
    )


def _encode(
    values: dict[str, Any],
    extras: Fields | None,
    allowed: tuple[str, ...],
    reserved: tuple[str, ...],
) -> str:
    if extras is not None:
        _require(isinstance(extras, Mapping), "invalid extensions")
        for name, value in extras.items():
            _require(
                name in allowed and name not in values and name not in reserved,
                "disallowed extension",
            )
            values[name] = value
    return b64url_encode(json.dumps(values, separators=(",", ":"), allow_nan=False).encode())


@verification_operation
def create_dpop_proof(
    *,
    purpose: Purpose,
    method: str,
    uri: str,
    key_provider: KeyProvider,
    access_token: str | None = None,
    expected_jkt: str | None = None,
    nonce: str | None = None,
    advertised_algorithms: tuple[str, ...] | None = None,
    policy: DPoPPolicy = DPoPPolicy(),
    extra_headers: Fields | None = None,
    extra_claims: Fields | None = None,
) -> str:
    """Sign a fresh proof. Pin expected_jkt to the thumbprint stored with a credential.

    Select standalone, token-endpoint or protected-resource from trusted configuration.
    Only protected-resource requires and accepts access_token. Supply the actual HTTP
    method and external HTTPS URI, including the original path. The proof excludes
    query, fragment and body. Use a dedicated persistent signing key.
    """
    target = _configure(purpose, method, uri, policy)
    _require((access_token is not None) == (purpose == "protected-resource"), "wrong token input")
    claims: dict[str, Any] = {"htm": method, "htu": target, "jti": secrets.token_urlsafe(16)}
    if access_token is not None:
        claims["ath"] = _ath(access_token)
    if nonce is not None:
        claims["nonce"] = _nonce(nonce)
    alg, public = _public(key_provider.signing_key()._raw, policy)
    _require(
        advertised_algorithms is None
        or (
            isinstance(advertised_algorithms, (tuple, list))
            and all(isinstance(a, str) for a in advertised_algorithms)
            and alg in advertised_algorithms
        ),
        "algorithm not accepted by recipient",
    )
    _require(expected_jkt is None or compute_thumbprint(public) == expected_jkt, "key mismatch")
    head = _encode(
        {"typ": "dpop+jwt", "alg": alg, "jwk": public},
        extra_headers,
        policy.allowed_headers,
        ("crit", "b64", "kid", "jku", "x5u"),
    )
    claims["iat"] = int(time.time())
    body = _encode(claims, extra_claims, policy.allowed_claims, ("nonce", "ath"))
    payload = f"{head}.{body}".encode()
    _require(len(head) <= 16384 and len(payload) + 87 <= policy.max_proof_bytes, "proof too large")
    proof, key, until = _inspect(head, body, purpose, policy)
    _fresh(proof.claims["iat"], policy, until)
    signature = key_provider.sign(payload)
    _require(
        len(signature) == 64 and verify_signature(key, payload, signature), "signing key mismatch"
    )
    _fresh(proof.claims["iat"], policy, until)
    return f"{head}.{body}.{b64url_encode(signature)}"


def _fields(
    headers: Iterable[tuple[str, str]], purpose: Purpose, limit: int
) -> tuple[tuple[tuple[str, str], ...], str, str | None]:
    lines: list[tuple[str, str]] = []
    credentials: dict[str, str] = {}
    size = 0
    for line in headers:
        _require(isinstance(line, (tuple, list)) and len(line) == 2, "invalid field line")
        name, value = line
        _require(
            isinstance(name, str) and isinstance(value, str) and _METHOD.fullmatch(name),
            "invalid field",
        )
        size += len(name) + len(value)
        _require(len(lines) < 1024 and size <= 2097152, "request fields too large")
        lines.append((name, value))
        name = name.lower()
        if name in ("dpop", "authorization"):
            _require(name not in credentials, "duplicate credentials")
            credentials[name] = value
    compact = credentials.get("dpop", "")
    _require(compact and len(compact) <= limit, "missing or oversized proof")
    auth = credentials.get("authorization")
    token = None
    if purpose == "protected-resource":
        match = re.fullmatch(r"DPoP +([^ ]+)", auth or "", re.I | re.ASCII)
        token = match[1] if match else ""
        _validate_token(token)
    elif purpose == "standalone":
        _require(auth is None, "unexpected authorization")
    else:
        _require(
            not re.search(r"(?:^|,)\s*(?:Bearer|DPoP)\b", auth or "", re.I),
            "unexpected access token",
        )
    return tuple(lines), compact, token


@verification_operation
def verify_dpop_proof(
    *,
    purpose: Purpose,
    method: str,
    uri: str,
    headers: Iterable[tuple[str, str]],
    check_and_record: Callable[[str, float], bool],
    validate_token: Callable[[str], DPoPTokenEvidence] | None = None,
    expected_nonce: str | Callable[[str], Check] | None = None,
    policy: DPoPPolicy = DPoPPolicy(),
) -> VerifiedDPoPProof:
    """Verify uncombined header lines against the trusted external HTTPS request URI.

    Select the same purpose as on creation. Never infer it from untrusted
    fields or fall back to standalone after a failed token check.
    Supply expected_nonce once issued. The token validator must authenticate the
    exact token, issuer, audience, activity, expiry and permissions. Scope the
    atomic insert-if-absent callback to the protection space across all replicas.
    Retain entries through the supplied Unix timestamp. Return False on conflict
    or capacity. Bound all synchronous dependencies with remaining_seconds().
    """
    target = _configure(purpose, method, uri, policy)
    _require(
        callable(check_and_record)
        and (
            callable(validate_token) if purpose == "protected-resource" else validate_token is None
        ),
        "invalid verifier dependencies",
    )
    _require(_SLOTS.acquire(blocking=False), "verification capacity exhausted")
    try:
        lines, compact, token = _fields(headers, purpose, policy.max_proof_bytes)
        remaining_seconds()
        head, body, sig = _compact_parts(compact)
        proof, key, until = _inspect(head, body, purpose, policy)
        signature = _decode_segment(sig)
        _require(
            len(signature) == 64 and verify_signature(key, f"{head}.{body}".encode(), signature),
            "invalid signature",
        )
        claims = proof.claims
        htu = claims["htu"]
        _require(
            claims["htm"] == method
            and "?" not in htu
            and "#" not in htu
            and (htu if policy.raw_path else _target(htu, False)) == target,
            "request mismatch",
        )
        if token is not None:
            _require(claims["ath"] == _ath(token), "token hash mismatch")
        iat = claims["iat"]
        _fresh(iat, policy, until)
        if callable(expected_nonce):
            until = min(until, _deadline(expected_nonce(_nonce(claims.get("nonce", "")))))
        else:
            _require(claims.get("nonce") == expected_nonce, "nonce mismatch")
        jkt = compute_thumbprint(key)
        if token is not None and validate_token is not None:
            _fresh(iat, policy, until)
            evidence = validate_token(token)
            _require(
                isinstance(evidence, DPoPTokenEvidence)
                and evidence.jkt == jkt
                and _number(evidence.valid_until),
                "invalid token evidence",
            )
            until = min(until, evidence.valid_until)
        request = DPoPRequest(proof.header, claims, proof.jwk, jkt, method, uri, purpose, lines)
        _fresh(iat, policy, until)
        if policy.after_signature is not None:
            until = min(until, _deadline(policy.after_signature(request)))
            _fresh(iat, policy, until)
        entry = (
            policy.replay_key(request)
            if policy.replay_key is not None
            else json.dumps([jkt, claims["jti"]], ensure_ascii=False)
        )
        retain = iat + policy.max_age_seconds + policy.replay_grace_seconds
        _require(
            isinstance(entry, str) and entry and len(entry.encode()) <= 8192 and _number(retain),
            "invalid replay entry",
        )
        _fresh(iat, policy, until)
        _require(check_and_record(entry, retain) is True, "replayed proof or unavailable store")
        _fresh(iat, policy, until)
        return VerifiedDPoPProof(proof.header, claims, proof.jwk, jkt)
    finally:
        _SLOTS.release()


@dataclass(frozen=True, slots=True)
class DPoPResourceState:
    """Keep the latest nonce and algorithms separately for each resource server."""

    origin: str
    nonce: str | None = None
    algorithms: tuple[str, ...] | None = None
    error: str | None = None


def _origin(url: httpx.URL) -> str:
    return _target(str(url.copy_with(path="/", query=None, fragment=None)), True)[:-1]


def read_dpop_resource_response(
    response: httpx.Response, previous: DPoPResourceState | None = None
) -> DPoPResourceState:
    """Capture a success nonce or a 401 DPoP challenge without retrying the request."""
    origin = _origin(response.request.url)
    _require(
        not response.history
        and not response.is_redirect
        and (previous is None or previous.origin == origin),
        "resource origin mismatch",
    )
    nonce = read_dpop_nonce(response.headers)
    algorithms = previous.algorithms if previous else None
    params: dict[str, str] = {}
    if response.status_code == 401:
        challenges = response.headers.get("WWW-Authenticate", "")
        _require(len(challenges) <= 16384, "challenge too large")
        dpop = False
        for part in parse_http_list(challenges):
            scheme = re.match(r"([^\s=]+)(?:\s+(?!\s|=)|$)", part)
            if scheme:
                dpop = scheme[1].lower() == "dpop"
                part = part[scheme.end() :]
            if not dpop or not part:
                continue
            match = re.fullmatch(r'([\w-]+)\s*=\s*(?:"(.*)"|([^\s"]+))', part)
            if not match:
                raise VerificationError(VerificationCode.RECORD_INVALID, "invalid DPoP challenge")
            name = match[1].lower()
            _require(name not in params, "duplicate challenge parameter")
            params[name] = match[2] if match[2] is not None else match[3]
        if params.get("error") == "use_dpop_nonce":
            _require(nonce, "missing challenge nonce")
        if "algs" in params:
            algorithms = tuple(params["algs"].split())
    return DPoPResourceState(
        origin, nonce or (previous.nonce if previous else None), algorithms, params.get("error")
    )


def attach_dpop_proof(
    request: httpx.Request,
    *,
    key_provider: KeyProvider,
    access_token: str,
    expected_jkt: str,
    state: DPoPResourceState | None = None,
    policy: DPoPPolicy = DPoPPolicy(),
    extra_headers: Fields | None = None,
    extra_claims: Fields | None = None,
) -> httpx.Request:
    """Attach credentials in place after client.build_request applies default headers.

    Send once with client.send(request, auth=None, follow_redirects=False).
    Never send the same prepared request again, even after a nonce challenge.
    """
    _require(
        "Authorization" not in request.headers and "DPoP" not in request.headers,
        "conflicting credentials",
    )
    _require(
        expected_jkt and (state is None or state.origin == _origin(request.url)),
        "missing binding or resource origin mismatch",
    )
    proof = create_dpop_proof(
        purpose="protected-resource",
        method=request.method,
        uri=str(request.url),
        key_provider=key_provider,
        expected_jkt=expected_jkt,
        access_token=access_token,
        policy=policy,
        extra_headers=extra_headers,
        extra_claims=extra_claims,
        nonce=state.nonce if state else None,
        advertised_algorithms=state.algorithms if state else None,
    )
    request.headers["Authorization"] = f"DPoP {access_token}"
    request.headers["DPoP"] = proof
    return request

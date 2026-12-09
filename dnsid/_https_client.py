"""HTTPS helpers for bounded JWKS and status endpoint fetching."""

from __future__ import annotations

import datetime
import ipaddress
import json
import ssl
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from ._bounded_response import ACCEPT_ENCODING, BoundedBody
from ._verification_budget import (
    async_verification_operation,
    remaining_seconds,
    verification_operation,
)
from .enums import VerificationCode
from .exceptions import VerificationError
from .models import JWKS, AgentStatus, TLSCertificate
from .safe_transport import SSRF_BLOCK_MARKER, make_ssrf_safe_async_transport

_MAX_REDIRECTS = 5
_TIMEOUT = 10.0
_MAX_JWKS_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB
_MAX_STATUS_BODY_BYTES = 64 * 1024  # 64 KiB

_Verify = bool | str | ssl.SSLContext


# ---------------------------------------------------------------------------
# JWKS fetch
# ---------------------------------------------------------------------------


@verification_operation
def fetch_jwks(
    ku: str,
    allowed_host: str,
    verify: _Verify = True,
    transport: httpx.BaseTransport | None = None,
    domain_boundary: bool = False,
    client: httpx.Client | None = None,
    *, revalidate: bool = False,
) -> tuple[JWKS, TLSCertificate]:
    """Fetch a bounded JWKS with redirects pinned to a host or domain boundary.

    When *client* is supplied it remains caller-owned. Otherwise a finite-timeout
    client is created and closed for this call. A supplied *transport* handles TLS
    and DNS routing, so *verify* is then ignored.
    """
    _assert_https_redirect(ku)
    owned_client = client is None
    if client is None:
        client = _create_https_client(verify=verify, transport=transport)

    url = ku
    try:
        for _ in range(_MAX_REDIRECTS + 1):
            try:
                with client.stream(
                    "GET", url,
                    headers={"Accept-Encoding": ACCEPT_ENCODING,
                             **({"Cache-Control": "no-cache"} if revalidate else {})},
                    follow_redirects=False,
                    timeout=remaining_seconds(10.0),
                ) as response:
                    if response.is_redirect and response.headers.get("location"):
                        location = urljoin(url, response.headers.get("location", ""))
                        _assert_same_host_https_redirect(location, allowed_host, domain_boundary)
                        url = location
                        continue

                    tls_cert = _extract_tls_cert(response)
                    if response.status_code != 200:
                        raise _http_error(url, response.status_code)

                    body = _read_limited(
                        response,
                        _MAX_JWKS_BODY_BYTES,
                        VerificationCode.RECORD_INVALID,
                        f"JWKS response body too large for {url!r}",
                    )
            except VerificationError:
                raise
            except httpx.TransportError as exc:
                raise _jwks_transport_error(url, exc) from exc

            return _parse_jwks_body(body, url), tls_cert
    finally:
        if owned_client:
            client.close()

    raise VerificationError(
        VerificationCode.FETCH_POLICY_DENIED,
        f"Too many redirects fetching JWKS at {ku!r}",
    )


@async_verification_operation
async def async_fetch_jwks(
    ku: str,
    allowed_host: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    domain_boundary: bool = False,
    client: httpx.AsyncClient | None = None,
    revalidate: bool = False,
) -> tuple[JWKS, TLSCertificate]:
    """Fetch bounded key sets asynchronously with the synchronous HTTPS rules.

    Redirects stay within the exact host or selected domain boundary. The
    default transport enforces SSRF protection. A supplied client remains
    caller-owned; otherwise this call closes its client, including on cancellation.
    When ``revalidate=True``, require HTTP cache revalidation on every redirect hop.
    """
    _assert_https_redirect(ku)
    owned_client = client is None
    if client is None:
        client = httpx.AsyncClient(
            transport=transport if transport is not None else make_ssrf_safe_async_transport(),
            follow_redirects=False, timeout=_TIMEOUT,
        )
    url = ku
    try:
        for _ in range(_MAX_REDIRECTS + 1):
            try:
                async with client.stream(
                    "GET", url, headers={"Accept-Encoding": ACCEPT_ENCODING,
                                         **({"Cache-Control": "no-cache"} if revalidate else {})},
                    follow_redirects=False, timeout=remaining_seconds(10.0),
                ) as response:
                    if response.is_redirect and response.headers.get("location"):
                        location = urljoin(url, response.headers.get("location", ""))
                        _assert_same_host_https_redirect(location, allowed_host, domain_boundary)
                        url = location
                        continue
                    tls_cert = _extract_tls_cert(response)
                    if response.status_code != 200:
                        raise _http_error(url, response.status_code)
                    body = await _async_read_limited(
                        response, _MAX_JWKS_BODY_BYTES, VerificationCode.RECORD_INVALID,
                        f"JWKS response body too large for {url!r}",
                    )
            except httpx.TransportError as exc:
                raise _jwks_transport_error(url, exc) from exc
            return _parse_jwks_body(body, url), tls_cert
    finally:
        if owned_client:
            await client.aclose()
    raise VerificationError(
        VerificationCode.FETCH_POLICY_DENIED,
        f"Too many redirects fetching JWKS at {ku!r}",
    )


def _parse_jwks_body(body: bytes, url: str) -> JWKS:
    try:
        return _parse_jwks_document(json.loads(body))
    except (ValueError, UnicodeError) as exc:
        raise VerificationError(
            VerificationCode.RECORD_INVALID, f"JWKS response is not valid JSON for {url!r}",
        ) from exc


def _parse_jwks_document(data: object) -> JWKS:
    from ._crypto import jwk_from_dict

    try:
        if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
            raise ValueError("JWKS must contain a keys array")
        jwks = JWKS(keys=[jwk_from_dict(k) for k in data["keys"]])
        jwks.validate()
        return jwks
    except VerificationError:
        raise
    except Exception as exc:
        raise VerificationError(
            VerificationCode.RECORD_INVALID, "invalid JWKS document",
        ) from exc


def _http_error(url: str, status: int) -> VerificationError:
    return VerificationError(
        VerificationCode.HTTP_ERROR,
        f"Endpoint returned HTTP {status} for {url!r}",
        http_status=status,
        transient=status in (408, 429) or 500 <= status <= 599,
    )


def _transport_error(
    url: str, exc: BaseException, unavailable: VerificationCode,
) -> VerificationError:
    cause: BaseException | None = exc
    seen: set[int] = set()
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if isinstance(cause, ssl.SSLError) or SSRF_BLOCK_MARKER in str(cause):
            detail = (
                f"SSRF guard rejected endpoint ({SSRF_BLOCK_MARKER})"
                if SSRF_BLOCK_MARKER in str(cause) else "TLS/policy failure"
            )
            return VerificationError(
                VerificationCode.FETCH_POLICY_DENIED
                if SSRF_BLOCK_MARKER in str(cause) else VerificationCode.TLS_ERROR,
                f"{detail} fetching {url!r}", cause=exc,
            )
        cause = cause.__cause__ or cause.__context__
    return VerificationError(
        unavailable, f"Endpoint unavailable: {url!r}", transient=True, cause=exc,
    )


def _jwks_transport_error(url: str, exc: httpx.TransportError) -> VerificationError:
    return _transport_error(url, exc, VerificationCode.JWKS_UNAVAILABLE)


# ---------------------------------------------------------------------------
# Status endpoint fetch
# ---------------------------------------------------------------------------


@verification_operation
def fetch_agent_status(
    su: str,
    verify: _Verify = True,
    transport: httpx.BaseTransport | None = None,
    client: httpx.Client | None = None,
    *, revalidate: bool = False,
) -> AgentStatus:
    """Fetch and parse the bounded agent status endpoint over strict HTTPS.

    HTTPS redirects may change hosts. A supplied *client* remains caller-owned.
    Otherwise this call creates and closes a finite-timeout client.
    """
    _assert_https_redirect(su)
    owned_client = client is None
    if client is None:
        client = _create_https_client(verify=verify, transport=transport)

    url = su
    try:
        for _ in range(_MAX_REDIRECTS + 1):
            try:
                with client.stream(
                    "GET",
                    url,
                    headers={
                        "Accept": "application/json", "Accept-Encoding": ACCEPT_ENCODING,
                        **({"Cache-Control": "no-cache"} if revalidate else {}),
                    },
                    follow_redirects=False,
                    timeout=remaining_seconds(10.0),
                ) as response:
                    if response.is_redirect and response.headers.get("location"):
                        location = urljoin(url, response.headers.get("location", ""))
                        _assert_https_redirect(location)
                        url = location
                        continue

                    if response.status_code != 200:
                        raise _http_error(url, response.status_code)

                    body = _read_limited(
                        response,
                        _MAX_STATUS_BODY_BYTES,
                        VerificationCode.RECORD_INVALID,
                        f"Status response body too large for {url!r}",
                    )
            except VerificationError:
                raise
            except httpx.TransportError as exc:
                raise _status_transport_error(url, exc) from exc

            return _parse_status_body(body, url)
    finally:
        if owned_client:
            client.close()

    raise VerificationError(
        VerificationCode.FETCH_POLICY_DENIED,
        f"Too many redirects fetching status at {su!r}",
    )


@async_verification_operation
async def async_fetch_agent_status(
    su: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    client: httpx.AsyncClient | None = None,
    revalidate: bool = False,
) -> AgentStatus:
    """Fetch bounded status asynchronously with the synchronous HTTPS rules.

    A supplied client remains caller-owned. Otherwise this call owns its client
    and closes every response and connection, including on cancellation.
    When ``revalidate=True``, require HTTP cache revalidation on every redirect hop.
    """
    _assert_https_redirect(su)
    owned_client = client is None
    if client is None:
        client = httpx.AsyncClient(
            transport=transport if transport is not None else make_ssrf_safe_async_transport(),
            follow_redirects=False, timeout=_TIMEOUT,
        )
    url = su
    try:
        for _ in range(_MAX_REDIRECTS + 1):
            try:
                async with client.stream(
                    "GET", url, headers={
                        "Accept": "application/json", "Accept-Encoding": ACCEPT_ENCODING,
                        **({"Cache-Control": "no-cache"} if revalidate else {}),
                    },
                    follow_redirects=False, timeout=remaining_seconds(10.0),
                ) as response:
                    if response.is_redirect and response.headers.get("location"):
                        location = urljoin(url, response.headers.get("location", ""))
                        _assert_https_redirect(location)
                        url = location
                        continue
                    if response.status_code != 200:
                        raise _http_error(url, response.status_code)
                    body = await _async_read_limited(
                        response, _MAX_STATUS_BODY_BYTES, VerificationCode.RECORD_INVALID,
                        f"Status response body too large for {url!r}",
                    )
            except httpx.TransportError as exc:
                raise _status_transport_error(url, exc) from exc
            return _parse_status_body(body, url)
    finally:
        if owned_client:
            await client.aclose()
    raise VerificationError(
        VerificationCode.FETCH_POLICY_DENIED,
        f"Too many redirects fetching status at {su!r}",
    )


def _status_transport_error(url: str, exc: httpx.TransportError) -> VerificationError:
    return _transport_error(url, exc, VerificationCode.STATUS_UNAVAILABLE)


def _parse_status_body(body: bytes | bytearray, url: str) -> AgentStatus:
    try:
        data = json.loads(body)
    except Exception as exc:
        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            f"Status endpoint returned non-JSON response for {url!r}",
        ) from exc
    try:
        status = _parse_agent_status_from_dict(data)
        status.validate()
        return status
    except Exception as exc:
        raise VerificationError(
            VerificationCode.RECORD_INVALID, "invalid agent status document",
        ) from exc


def _parse_agent_status_from_dict(data: object) -> AgentStatus:
    """Parse a raw status response dict into an AgentStatus.

    Accepts protocol status documents directly or nested in a registry API
    response's ``protocolStatus`` field.
    """
    if not isinstance(data, dict):
        data = {}
    protocol_status = data.get("protocolStatus")
    if isinstance(protocol_status, dict):
        data = protocol_status
    raw_state = data.get("state") or data.get("status", "")
    last_transition_raw = data.get("lastTransitionAt") or data.get("updated_at", "")
    try:
        last_transition = datetime.datetime.fromisoformat(
            last_transition_raw.replace("Z", "+00:00")
            if isinstance(last_transition_raw, str)
            else ""
        )
    except (ValueError, AttributeError):
        last_transition = datetime.datetime.min.replace(tzinfo=datetime.UTC)

    return AgentStatus(
        state=raw_state,
        last_transition_at=last_transition,
        revocation_reason=data.get("revocationReason") or data.get("revocation_reason", ""),
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _create_https_client(
    verify: _Verify = True,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """Create a finite-timeout client; its owner must close it."""
    if transport is not None:
        return httpx.Client(transport=transport, follow_redirects=False, timeout=_TIMEOUT)
    return httpx.Client(verify=verify, follow_redirects=False, timeout=_TIMEOUT)


def _read_limited(
    response: httpx.Response,
    limit: int,
    code: VerificationCode,
    message: str,
    *, decode_content: bool = True,
) -> bytes:
    """Read bounded bytes, including bounded gzip/deflate decompression."""
    body = BoundedBody(
        response, limit, lambda: VerificationError(code, message),
        invalid=lambda detail: VerificationError(code, detail), decode_content=decode_content,
    )
    chunks = response.iter_bytes() if response.is_stream_consumed else response.iter_raw()
    for chunk in chunks:
        body.append(chunk)
    return body.finish()


async def _async_read_limited(
    response: httpx.Response, limit: int, code: VerificationCode, message: str,
) -> bytes:
    """Read decoded async bytes with a bound on decompression allocations."""
    body = BoundedBody(
        response, limit, lambda: VerificationError(code, message),
        invalid=lambda detail: VerificationError(code, detail),
    )
    chunks = response.aiter_bytes() if response.is_stream_consumed else response.aiter_raw()
    async for chunk in chunks:
        body.append(chunk)
    return body.finish()


def _assert_https_redirect(location: str) -> None:
    """Require an absolute HTTPS URL without credentials or a fragment."""
    try:
        parsed = urlparse(location)
        parsed.port
    except ValueError as exc:
        raise VerificationError(
            VerificationCode.TLS_ERROR,
            f"Invalid HTTPS URL {location!r}: {exc}",
        ) from exc
    if parsed.username is not None or parsed.password is not None or "#" in location:
        raise VerificationError(
            VerificationCode.FETCH_POLICY_DENIED,
            "URL credentials and fragments are forbidden",
        )
    if parsed.scheme != "https" or parsed.hostname is None:
        raise VerificationError(
            VerificationCode.TLS_ERROR, f"URL must be absolute HTTPS: {location!r}",
        )


def _host_allowed(
    host: str,
    allowed_host: str,
    domain_boundary: bool = False,
    *,
    ignore_root_dot: bool = False,
) -> bool:
    """Return whether *host* stays on *allowed_host*.

    *host* is allowed when it equals *allowed_host* or, with *domain_boundary*,
    lies at or beneath it on a DNS-label boundary.

    Both names are compared in the canonical form produced by ``normalize_fqdn``
    (UTS 46 mapping, A-label encoding, ASCII lowercase): the name that is
    resolved and presented as TLS SNI. The boundary is therefore enforced on the
    name that will be dialed, however a caller spelled *allowed_host*.

    A trailing dot is not canonicalized away: both sides must agree on it, so
    that a pinned fetch dials exactly the published host. *ignore_root_dot*
    lifts that rule for callers that match a presented name rather than pin a
    redirect (Web Bot Auth discovery, where "agent.example." and
    "agent.example" name the same signer).

    An IP literal matches only the same address and never a domain boundary,
    because an address has no parent domain ("4.3.2.1" is not beneath "3.2.1").
    A host that is neither a valid DNS name nor an IP literal is never allowed;
    in particular there is no fallback to comparing the host as written.
    """
    from ._utils import normalize_fqdn
    from .exceptions import ValidationError

    try:
        host_address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        try:
            return host_address == ipaddress.ip_address(allowed_host)
        except ValueError:
            return False
    if not ignore_root_dot and host.endswith(".") != allowed_host.endswith("."):
        return False
    try:
        canonical_host = normalize_fqdn(host)
        canonical_allowed = normalize_fqdn(allowed_host)
    except ValidationError:
        return False
    return canonical_host == canonical_allowed or (
        domain_boundary and canonical_host.endswith("." + canonical_allowed)
    )


def _assert_same_host_https_redirect(
    location: str,
    allowed_host: str,
    domain_boundary: bool = False,
    *,
    ignore_root_dot: bool = False,
) -> None:
    """Reject redirects outside the selected HTTPS host boundary.

    See :func:`_host_allowed` for the comparison rules and *ignore_root_dot*.
    """
    _assert_https_redirect(location)
    host = urlparse(location).hostname
    if host and not _host_allowed(
        host, allowed_host, domain_boundary, ignore_root_dot=ignore_root_dot
    ):
        raise VerificationError(
            VerificationCode.TLS_ERROR,
            f"Redirect changes host from {allowed_host!r} to {host!r}",
        )


def _peer_ssl_object(response: httpx.Response) -> Any:
    """Return the TLS socket behind *response*, or None when there is none.

    httpx exposes the socket through the ``network_stream`` extension
    (``get_extra_info("ssl_object")``); it has not published a top-level
    ``ssl_object`` extension since httpcore 0.14.  The legacy key is still
    honoured so a custom transport can hand the socket over directly.
    """
    stream = response.extensions.get("network_stream")
    if stream is not None:
        try:
            ssl_obj = stream.get_extra_info("ssl_object")
        except Exception:
            ssl_obj = None
        if ssl_obj is not None:
            return ssl_obj
    return response.extensions.get("ssl_object")


def _extract_tls_cert(response: httpx.Response) -> TLSCertificate:
    """Extract TLS certificate details from an httpx response, if available."""
    try:
        ssl_obj = _peer_ssl_object(response)
        if ssl_obj is None:
            return TLSCertificate()

        # Positional on purpose: httpx hands back the low-level
        # ``_ssl._SSLSocket``, whose getpeercert() rejects keyword arguments.
        cert_der: bytes | None = ssl_obj.getpeercert(True)
        if not cert_der:
            return TLSCertificate()

        from cryptography import x509

        cert = x509.load_der_x509_certificate(cert_der)

        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            dns_names = [n.value for n in san_ext.value if isinstance(n, x509.DNSName)]
        except x509.ExtensionNotFound:
            dns_names = []

        return TLSCertificate(
            not_after=cert.not_valid_after_utc,
            san_dns_names=dns_names,
            der=cert_der,
        )
    except Exception:
        return TLSCertificate()

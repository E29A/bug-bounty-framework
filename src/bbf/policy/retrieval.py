"""Bounded policy-page retrieval with redirect and SSRF protections."""

from __future__ import annotations

import http.client
import hashlib
import ipaddress
import queue
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import Message
from typing import Callable, cast
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bbf.errors import FrameworkError, ValidationError

MAX_RESPONSE_BYTES = 2_000_000
MAX_REDIRECTS = 5
REQUEST_TIMEOUT_SECONDS = 8.0
SUPPORTED_CONTENT_TYPES = {
    "text/html", "application/xhtml+xml", "text/plain", "text/markdown", "application/json",
}
SENSITIVE_QUERY_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization", "code", "key",
    "password", "secret", "session", "signature", "token",
}


class PolicyFetchError(FrameworkError):
    """A policy source could not be retrieved safely."""

    def __init__(self, message: str, http_status: int | None = None,
                 final_url: str | None = None, redirect_history: tuple = ()) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.final_url = final_url
        self.redirect_history = redirect_history


@dataclass(frozen=True)
class RedirectRecord:
    url: str
    status: int
    location: str


@dataclass(frozen=True)
class RetrievedPolicy:
    original_url: str
    final_url: str
    retrieved_at: str
    http_status: int | None
    content_type: str
    content_sha256: str
    content: bytes
    text: str
    redirect_history: tuple[RedirectRecord, ...]


Resolver = Callable[..., list[tuple]]
ConnectionFactory = Callable[[str, int, str, float, bool], http.client.HTTPConnection]


def _resolve(host: str, port: int, resolver: Resolver, timeout: float) -> str:
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        result_queue: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

        def resolve() -> None:
            try:
                result_queue.put((True, resolver(host, port, type=socket.SOCK_STREAM)))
            except BaseException as exc:
                result_queue.put((False, exc))

        threading.Thread(target=resolve, daemon=True, name="bbf-policy-dns").start()
        try:
            succeeded, result = result_queue.get(timeout=timeout)
            if not succeeded:
                if isinstance(result, OSError):
                    raise result
                raise PolicyFetchError(f"Could not resolve policy host {host}")
            rows = cast(list[tuple], result)
        except queue.Empty as exc:
            raise PolicyFetchError(f"DNS resolution timed out for policy host {host}") from exc
        except OSError as exc:
            raise PolicyFetchError(f"Could not resolve policy host {host}: {exc}") from exc
        addresses = list(dict.fromkeys(row[4][0] for row in rows))
    if not addresses:
        raise PolicyFetchError(f"Policy host {host} resolved to no addresses")
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError as exc:
            raise PolicyFetchError(f"Policy host {host} returned an invalid address") from exc
        if not parsed.is_global:
            raise PolicyFetchError(
                f"Policy host {host} resolves to a restricted network address ({parsed})"
            )
    # Pin the selected address for the actual socket connection to prevent DNS rebinding.
    return addresses[0]


def _validate_url(url: str, resolver: Resolver, timeout: float) -> tuple[str, int, str, str]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise PolicyFetchError(f"Malformed policy URL: {exc}") from exc
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise PolicyFetchError("Policy URL must be an absolute HTTP or HTTPS URL")
    if parts.username is not None or parts.password is not None:
        raise PolicyFetchError("Credentials in policy URLs are not supported")
    if parts.fragment:
        raise PolicyFetchError("Policy URL fragments are not supported")
    query_keys = {key.lower() for key, _ in parse_qsl(parts.query, keep_blank_values=True)
                  if key.lower() in SENSITIVE_QUERY_KEYS}
    if query_keys:
        raise PolicyFetchError("Policy URL contains a credential-like query parameter")
    expected_port = 443 if parts.scheme.lower() == "https" else 80
    if port is not None and port != expected_port:
        raise PolicyFetchError(f"Policy retrieval only permits the default port {expected_port}")
    try:
        host = parts.hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PolicyFetchError("Policy host name cannot be encoded safely") from exc
    address = _resolve(host, expected_port, resolver, timeout)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, expected_port, address, path


def _connection(host: str, port: int, address: str, timeout: float,
                use_tls: bool) -> http.client.HTTPConnection:
    class PinnedHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection((address, port), self.timeout)

    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw = socket.create_connection((address, port), self.timeout)
            try:
                self.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            except BaseException:
                raw.close()
                raise

    if use_tls:
        return PinnedHTTPSConnection(host, port, timeout=timeout)
    return PinnedHTTPConnection(host, port, timeout=timeout)


def safe_url_reference(url: str) -> str:
    """Remove URL userinfo and credential-like query values before persistence."""
    try:
        parts = urlsplit(url)
        query = urlencode([
            (key, "[REDACTED]" if key.lower() in SENSITIVE_QUERY_KEYS else value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ])
        if not parts.scheme and not parts.netloc:
            return urlunsplit(("", "", parts.path, query, ""))
        host = parts.hostname or "[invalid-host]"
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        netloc = host + (f":{port}" if port else "")
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except (ValueError, UnicodeError):
        return "<invalid-policy-url>"


def _decode_content(content: bytes, content_type_header: str) -> tuple[str, str]:
    if not content_type_header.strip():
        raise PolicyFetchError("Policy response is missing a Content-Type header")
    message = Message()
    message["content-type"] = content_type_header
    media_type = message.get_content_type().lower()
    if media_type not in SUPPORTED_CONTENT_TYPES:
        raise PolicyFetchError(f"Unsupported policy content type: {media_type}")
    charset = message.get_content_charset() or "utf-8"
    try:
        return content_type_header.strip(), content.decode(charset, errors="replace")
    except LookupError as exc:
        raise PolicyFetchError(f"Unsupported policy character encoding: {charset}") from exc


class PolicyRetriever:
    """Fetch one explicitly supplied policy URL without following unsafe redirects."""

    def __init__(self, resolver: Resolver = socket.getaddrinfo,
                 connection_factory: ConnectionFactory = _connection,
                 timeout: float = REQUEST_TIMEOUT_SECONDS,
                 max_bytes: int = MAX_RESPONSE_BYTES,
                 max_redirects: int = MAX_REDIRECTS) -> None:
        self.resolver = resolver
        self.connection_factory = connection_factory
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects

    def fetch(self, original_url: str) -> RetrievedPolicy:
        if self.max_bytes < 1 or self.timeout <= 0 or self.max_redirects < 0:
            raise ValidationError("Policy retrieval limits must be positive")
        current_url = original_url
        redirect_history: list[RedirectRecord] = []
        try:
            first_scheme = urlsplit(original_url).scheme.lower()
        except ValueError as exc:
            raise PolicyFetchError(f"Malformed policy URL: {exc}") from exc
        deadline = time.monotonic() + self.timeout
        for redirect_number in range(self.max_redirects + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PolicyFetchError("Policy retrieval exceeded the request timeout")
            host, port, address, path = _validate_url(current_url, self.resolver, remaining)
            use_tls = urlsplit(current_url).scheme.lower() == "https"
            if first_scheme == "https" and not use_tls:
                raise PolicyFetchError("HTTPS policy redirects may not downgrade to HTTP")
            connection: http.client.HTTPConnection | None = None
            status: int | None = None
            try:
                connection = self.connection_factory(host, port, address, remaining, use_tls)
                connection.request("GET", path, headers={
                    "Host": f"[{host}]" if ":" in host else host,
                    "User-Agent": "bug-bounty-framework-policy-fetch/0.2",
                    "Accept": "text/html, application/xhtml+xml, text/plain, text/markdown, application/json",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                })
                response = connection.getresponse()
                status = int(response.status)
                location = response.getheader("Location")
                if status in {301, 302, 303, 307, 308}:
                    if not location:
                        raise PolicyFetchError(f"Policy server returned HTTP {status} without Location")
                    try:
                        next_url = urljoin(current_url, location)
                    except ValueError as exc:
                        raise PolicyFetchError(f"Policy server returned a malformed redirect: {exc}") from exc
                    redirect_history.append(RedirectRecord(current_url, status, next_url))
                    if redirect_number >= self.max_redirects:
                        raise PolicyFetchError("Policy retrieval exceeded the redirect limit",
                                               status, next_url, tuple(redirect_history))
                    try:
                        next_scheme = urlsplit(next_url).scheme.lower()
                    except ValueError as exc:
                        raise PolicyFetchError(f"Policy server returned a malformed redirect: {exc}") from exc
                    if first_scheme == "https" and next_scheme != "https":
                        raise PolicyFetchError("HTTPS policy redirects may not downgrade to HTTP",
                                               status, next_url, tuple(redirect_history))
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise PolicyFetchError("Policy retrieval exceeded the request timeout",
                                               status, next_url, tuple(redirect_history))
                    try:
                        _validate_url(next_url, self.resolver, remaining)
                    except PolicyFetchError as exc:
                        exc.http_status = status
                        exc.final_url = next_url
                        exc.redirect_history = tuple(redirect_history)
                        raise
                    current_url = next_url
                    continue
                if status < 200 or status >= 300:
                    raise PolicyFetchError(f"Policy server returned HTTP {status}", status, current_url,
                                           tuple(redirect_history))
                encoding = (response.getheader("Content-Encoding", "identity") or "identity").lower()
                if encoding not in {"", "identity"}:
                    raise PolicyFetchError(f"Unsupported content encoding: {encoding}")
                content_length = response.getheader("Content-Length")
                if content_length:
                    try:
                        if int(content_length) > self.max_bytes:
                            raise PolicyFetchError("Policy response exceeds the configured size limit")
                    except ValueError as exc:
                        raise PolicyFetchError("Policy response has an invalid Content-Length") from exc
                chunks: list[bytes] = []
                total = 0
                while True:
                    if time.monotonic() > deadline:
                        raise PolicyFetchError("Policy retrieval exceeded the request timeout")
                    chunk = response.read(min(64 * 1024, self.max_bytes + 1 - total))
                    if time.monotonic() > deadline:
                        raise PolicyFetchError("Policy retrieval exceeded the request timeout")
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > self.max_bytes:
                        raise PolicyFetchError("Policy response exceeds the configured size limit")
                content = b"".join(chunks)
                content_type, text = _decode_content(
                    content, response.getheader("Content-Type", "") or ""
                )
                return RetrievedPolicy(
                    original_url=original_url,
                    final_url=current_url,
                    retrieved_at=datetime.now(UTC).isoformat(),
                    http_status=status,
                    content_type=content_type,
                    content_sha256=hashlib.sha256(content).hexdigest(),
                    content=content,
                    text=text,
                    redirect_history=tuple(redirect_history),
                )
            except PolicyFetchError as exc:
                if exc.http_status is None:
                    exc.http_status = status
                if exc.final_url is None:
                    exc.final_url = current_url
                if not exc.redirect_history:
                    exc.redirect_history = tuple(redirect_history)
                raise
            except (OSError, TimeoutError, http.client.HTTPException, ssl.SSLError) as exc:
                raise PolicyFetchError(f"Policy retrieval failed safely: {exc}", status,
                                       current_url, tuple(redirect_history)) from exc
            finally:
                if connection is not None:
                    try:
                        connection.close()
                    except OSError:
                        pass
        raise PolicyFetchError("Policy retrieval did not produce a response")

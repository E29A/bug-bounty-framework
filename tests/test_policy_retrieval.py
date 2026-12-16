import hashlib
import socket
import time

import pytest

from bbf.policy.retrieval import PolicyFetchError, PolicyRetriever


PUBLIC = "93.184.216.34"


def resolver_for(address=PUBLIC):
    def resolve(host, port, type):  # noqa: A002 - mirrors socket.getaddrinfo signature
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]
    return resolve


class FakeResponse:
    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = {key.lower(): value for key, value in (headers or {}).items()}
        self.body = body
        self.offset = 0

    def getheader(self, name, default=None):
        return self.headers.get(name.lower(), default)

    def read(self, size=-1):
        if size < 0:
            size = len(self.body)
        chunk = self.body[self.offset:self.offset + size]
        self.offset += len(chunk)
        return chunk


class FakeConnection:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.request_args = None
        self.closed = False

    def request(self, method, path, headers):
        self.request_args = (method, path, headers)
        if self.error:
            raise self.error

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def factory_for(*connections):
    rows = list(connections)
    calls = []

    def factory(host, port, address, timeout, use_tls):
        calls.append((host, port, address, timeout, use_tls))
        return rows.pop(0)
    return factory, calls


def test_successful_fetch_preserves_hash_and_http_provenance():
    body = b"<html><script>alert(1)</script><p>In scope: app.example.org</p></html>"
    connection = FakeConnection(FakeResponse(200, {"Content-Type": "text/html; charset=utf-8",
                                                   "Content-Length": str(len(body))}, body))
    factory, calls = factory_for(connection)
    result = PolicyRetriever(resolver_for(), factory).fetch("https://policy.example.org/rules")
    assert result.original_url == "https://policy.example.org/rules"
    assert result.final_url == result.original_url
    assert result.http_status == 200
    assert result.content_type.startswith("text/html; charset=utf-8")
    assert result.content_sha256 == hashlib.sha256(body).hexdigest()
    assert result.retrieved_at
    assert result.redirect_history == ()
    assert calls[0][2] == PUBLIC
    assert calls[0][4] is True
    assert connection.closed


def test_redirect_history_is_recorded_and_destination_revalidated():
    first = FakeConnection(FakeResponse(302, {"Location": "/new-policy"}))
    body = b"Policy text"
    second = FakeConnection(FakeResponse(200, {"Content-Type": "text/plain"}, body))
    factory, calls = factory_for(first, second)
    result = PolicyRetriever(resolver_for(), factory).fetch("https://policy.example.org/old")
    assert result.final_url == "https://policy.example.org/new-policy"
    assert len(result.redirect_history) == 1
    assert calls[0][2] == calls[1][2] == PUBLIC


def test_redirect_to_loopback_is_blocked_before_second_request():
    first = FakeConnection(FakeResponse(302, {"Location": "https://127.0.0.1/private"}))
    factory, calls = factory_for(first)
    with pytest.raises(PolicyFetchError, match="restricted network") as error:
        PolicyRetriever(resolver_for(), factory).fetch("https://policy.example.org/rules")
    assert len(calls) == 1
    assert error.value.http_status == 302
    assert error.value.final_url == "https://127.0.0.1/private"
    assert error.value.redirect_history[0].status == 302


def test_dns_ssrf_private_and_link_local_addresses_are_blocked():
    for address in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"):
        factory, calls = factory_for(FakeConnection())
        with pytest.raises(PolicyFetchError, match="restricted network"):
            PolicyRetriever(resolver_for(address), factory).fetch("https://policy.example.org/")
        assert calls == []


def test_mixed_public_and_restricted_dns_answers_are_blocked():
    def mixed(host, port, type):  # noqa: A002
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", port))]
    factory, calls = factory_for(FakeConnection())
    with pytest.raises(PolicyFetchError, match="restricted network"):
        PolicyRetriever(mixed, factory).fetch("https://policy.example.org/")
    assert calls == []


def test_dns_timeout_fails_closed():
    def slow_resolver(host, port, type):  # noqa: A002
        time.sleep(0.05)
        return resolver_for()(host, port, type)
    with pytest.raises(PolicyFetchError, match="DNS resolution timed out"):
        PolicyRetriever(slow_resolver, timeout=0.001).fetch("https://policy.example.org/")


def test_socket_timeout_is_reported_safely():
    factory, _ = factory_for(FakeConnection(error=TimeoutError("timed out")))
    with pytest.raises(PolicyFetchError, match="failed safely"):
        PolicyRetriever(resolver_for(), factory).fetch("https://policy.example.org/")


def test_response_size_limit_and_unsupported_content_type():
    oversized = FakeConnection(FakeResponse(200, {"Content-Type": "text/plain"}, b"123456"))
    factory, _ = factory_for(oversized)
    with pytest.raises(PolicyFetchError, match="size limit"):
        PolicyRetriever(resolver_for(), factory, max_bytes=5).fetch("https://policy.example.org/")
    unsupported = FakeConnection(FakeResponse(200, {"Content-Type": "application/pdf"}, b"%PDF"))
    factory, _ = factory_for(unsupported)
    with pytest.raises(PolicyFetchError, match="Unsupported policy content type"):
        PolicyRetriever(resolver_for(), factory).fetch("https://policy.example.org/")


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "http://user:pass@example.org/", "https://example.org:8443/",
    "https://example.org/?access_token=secret", "https://example.org/#fragment",
])
def test_unsafe_or_unsupported_urls_are_rejected(url):
    factory, calls = factory_for(FakeConnection())
    with pytest.raises(PolicyFetchError):
        PolicyRetriever(resolver_for(), factory).fetch(url)
    assert calls == []


def test_https_redirect_cannot_downgrade():
    response = FakeConnection(FakeResponse(302, {"Location": "http://policy.example.org/"}))
    factory, calls = factory_for(response)
    with pytest.raises(PolicyFetchError, match="downgrade"):
        PolicyRetriever(resolver_for(), factory).fetch("https://policy.example.org/")
    assert len(calls) == 1


def test_redirect_limit_is_enforced():
    first = FakeConnection(FakeResponse(302, {"Location": "/one"}))
    second = FakeConnection(FakeResponse(302, {"Location": "/two"}))
    factory, calls = factory_for(first, second)
    with pytest.raises(PolicyFetchError, match="redirect limit"):
        PolicyRetriever(resolver_for(), factory, max_redirects=1).fetch(
            "https://policy.example.org/start")
    assert len(calls) == 2


def test_store_preserves_retrieval_and_import_provenance_without_secrets(tmp_path):
    import json
    import hashlib

    from bbf.config import Settings
    from bbf.policy.repository import PolicyRepository
    from bbf.policy.service import fetch_policy, parse_stored_policy

    workspace = Settings.load(str(tmp_path / "workspace"))
    repository = PolicyRepository(workspace)
    body = b"In scope: app.example.org"
    connection = FakeConnection(FakeResponse(200, {"Content-Type": "text/plain"}, body))
    factory, _ = factory_for(connection)
    policy_id, _ = fetch_policy("https://policy.example.org/rules",
                                repository, PolicyRetriever(resolver_for(), factory))
    metadata = repository.metadata(policy_id)
    assert metadata["original_url"] == "https://policy.example.org/rules"
    assert metadata["final_url"] == "https://policy.example.org/rules"
    assert metadata["http_status"] == 200
    assert metadata["retrieved_at"]
    assert metadata["redirect_history"] == []
    assert metadata["content_sha256"] == hashlib.sha256(body).hexdigest()
    assert metadata["content_type"] == "text/plain"
    policy_dir = workspace.workspace / "policies" / policy_id
    assert (policy_dir / "source.bin").stat().st_mode & 0o777 == 0o600
    assert policy_dir.stat().st_mode & 0o777 == 0o700
    extraction = parse_stored_policy(repository, policy_id)
    assert extraction["candidates"][0]["value"] == "app.example.org"

    class FailedRetriever:
        def fetch(self, url):
            raise PolicyFetchError("credential-like URL was rejected")

    with pytest.raises(PolicyFetchError, match="manually supplied document"):
        fetch_policy("https://policy.example.org/?token=ultrasecret", repository, FailedRetriever())
    audit = workspace.audit_path.read_text()
    assert "ultrasecret" not in audit
    failed = [json.loads(line) for line in audit.splitlines()
              if json.loads(line).get("event") == "policy_retrieval_failed"]
    assert failed[0]["source_url"].endswith("token=%5BREDACTED%5D")


def test_imported_manual_document_is_supported(tmp_path):
    from bbf.config import Settings
    from bbf.policy.repository import PolicyRepository
    from bbf.policy.service import parse_stored_policy

    repository = PolicyRepository(Settings.load(str(tmp_path / "workspace")))
    body = b"In scope: manual.example.org"
    policy_id = repository.record_import("https://policy.example.org/rules", "text/plain", body)
    assert repository.metadata(policy_id)["retrieval_status"] == "imported"
    assert parse_stored_policy(repository, policy_id)["candidates"][0]["value"] == "manual.example.org"

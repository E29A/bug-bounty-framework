import pytest

from bbf.errors import ValidationError
from bbf.scope import load_manifest, validate_scope_asset, verified_allowlist


def write(tmp_path, text):
    path = tmp_path / "scope.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_extracted_assets_are_not_authorized(tmp_path):
    path = write(tmp_path, """version: 1
program: test
entries:
  - type: domain
    value: app.example.org
    status: extracted
""")
    with pytest.raises(ValidationError, match="No human-verified"):
        verified_allowlist(load_manifest(path))


@pytest.mark.parametrize("value", ["*.example.org", "https://*.example.org"])
def test_rejects_wildcards(tmp_path, value):
    kind = "url" if value.startswith("https") else "domain"
    path = write(tmp_path, f"""version: 1
program: test
entries:
  - type: {kind}
    value: '{value}'
    status: extracted
""")
    with pytest.raises(ValidationError, match="Wildcards"):
        load_manifest(path)


@pytest.mark.parametrize("value", [
    "https://user:password@github.example/org/repo",
    "https://github.example/org/repo?token=secret",
    "https://github.example/org/repo#fragment",
])
def test_repository_scope_rejects_credentials_and_query_material(value):
    with pytest.raises(ValidationError, match="Credentials, query parameters"):
        validate_scope_asset("repository", value)


def test_verified_entry_requires_source(tmp_path):
    path = write(tmp_path, """version: 1
program: test
entries:
  - type: ip
    value: 192.0.2.1
    status: verified
""")
    with pytest.raises(ValidationError, match="official policy source"):
        load_manifest(path)


def test_rejects_duplicate_entries(tmp_path):
    path = write(tmp_path, """version: 1
program: test
entries:
  - type: domain
    value: app.example.org
    status: extracted
  - type: domain
    value: APP.EXAMPLE.ORG
    status: excluded
""")
    with pytest.raises(ValidationError, match="Duplicate/conflicting"):
        load_manifest(path)

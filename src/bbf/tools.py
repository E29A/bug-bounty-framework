"""Disabled-by-default tool inventory and scope-bound execution manager."""

from __future__ import annotations

import json
import hashlib
import configparser
import os
import re
import signal
import shutil
import subprocess
import threading
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from bbf.config import Settings
from bbf.errors import SafetyError, ValidationError
from bbf.policy.snapshots import ScopeSnapshots
from bbf.scope import validate_scope_asset

OUTPUT_LIMIT = 2 * 1024 * 1024
SECRET_RE = re.compile(
    r"(?i)(token|password|secret|credential|(?:api|private)?[_-]?key|authorization)"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)


@dataclass(frozen=True)
class ToolSpec:
    key: str
    name: str
    executable: str
    version_args: tuple[str, ...]
    purpose: str
    mode: str
    execution_supported: bool
    installation_url: str


@dataclass(frozen=True)
class ToolResult:
    tool: str
    status: str
    exit_code: int | None
    started_at: str
    finished_at: str
    command: tuple[str, ...]
    output: dict[str, Any]
    error: str | None = None


ToolRunner = Callable[..., subprocess.CompletedProcess[str]]


TOOL_SPECS = {
    "burp": ToolSpec("burp", "Burp Suite", "burpsuite", (),
                      "HTTP traffic analysis and authorized web testing", "web", False,
                      "https://portswigger.net/burp/documentation/desktop/troubleshooting/launch-from-command-line"),
    "zap": ToolSpec("zap", "OWASP ZAP", "zaproxy", ("-version",),
                     "DAST and web application testing", "web", False,
                     "https://www.zaproxy.org/docs/desktop/"),
    "codeql": ToolSpec("codeql", "CodeQL", "codeql", ("version",),
                        "Query-based source analysis", "source", True,
                        "https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli"),
    "semgrep": ToolSpec("semgrep", "Semgrep", "semgrep", ("--version",),
                         "Rule-based source analysis", "source", True,
                         "https://semgrep.dev/docs/cli-reference/"),
    "slither": ToolSpec("slither", "Slither", "slither", ("--version",),
                         "Solidity and Vyper static analysis", "source", True,
                         "https://github.com/crytic/slither/wiki/Usage"),
    "foundry": ToolSpec("foundry", "Foundry", "forge", ("--version",),
                         "Smart contract tests and fuzzing", "source", True,
                         "https://getfoundry.sh/introduction/installation/"),
    "echidna": ToolSpec("echidna", "Echidna", "echidna", ("--version",),
                         "Property-based smart contract fuzzing", "source", True,
                         "https://github.com/crytic/echidna"),
    "mythril": ToolSpec("mythril", "Mythril", "myth", ("version",),
                         "EVM symbolic analysis", "source", True,
                        "https://mythril-classic.readthedocs.io/en/master/installation.html"),
}


class ToolAdapter:
    """A fixed-argument adapter. User supplied strings never become shell syntax."""

    def __init__(self, spec: ToolSpec, runner: ToolRunner | None = None) -> None:
        self.spec = spec
        self.runner = runner or subprocess.run

    def availability(self, timeout: float = 5.0) -> dict[str, Any]:
        executable = shutil.which(self.spec.executable)
        if executable is None:
            return {"tool": self.spec.key, "available": False, "version": None,
                    "executable": self.spec.executable, "error": "Tool executable not found on PATH"}
        try:
            if not self.spec.version_args:
                return {"tool": self.spec.key, "available": True, "version": "unknown",
                        "executable": executable, "error": None}
            result = _invoke(self.runner, [executable, *self.spec.version_args],
                             timeout=timeout, env=_safe_environment())
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"tool": self.spec.key, "available": False, "version": None,
                    "executable": executable, "error": _redact(str(exc))}
        output = _redact((result.stdout + "\n" + result.stderr).strip())[:4096]
        if result.returncode != 0:
            return {"tool": self.spec.key, "available": False, "version": None,
                    "executable": executable, "error": output or f"Version check exited {result.returncode}"}
        return {"tool": self.spec.key, "available": True,
                "version": output.splitlines()[0] if output else "unknown",
                "executable": executable, "error": None}

    def validate_config(self, config: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(config, dict):
            raise ValidationError("Tool configuration must be a JSON object")
        if any(not isinstance(key, str) for key in config):
            raise ValidationError("Tool configuration keys must be strings")
        allowed = {
            "burp": set(), "zap": set(),
            "codeql": {"database", "query_pack", "output_file"},
            "semgrep": {"rules_file"},
            "slither": {"contract"}, "foundry": set(),
            "echidna": {"contract"}, "mythril": {"contract"},
        }[self.spec.key]
        unknown = set(config) - allowed
        if unknown:
            raise ValidationError(f"Unsupported {self.spec.name} configuration keys: {sorted(unknown)}")
        for key, value in config.items():
            if not isinstance(value, str) or not value.strip():
                raise ValidationError(f"Tool configuration {key} must be a non-empty path")
        return dict(config)

    def command(self, source_path: Path, config: dict[str, Any]) -> list[str]:
        root = source_path.resolve(strict=True)
        if not root.is_dir():
            raise ValidationError("Local source input must be a directory")
        cfg = self.validate_config(config)
        if not self.spec.execution_supported:
            raise SafetyError(f"{self.spec.name} execution is preview-only in Phase 4")
        if self.spec.key == "codeql":
            database = _inside_path(root, cfg.get("database"), "database")
            query_pack = _inside_path(root, cfg.get("query_pack"), "query_pack")
            output_file = _new_output_path(root, cfg.get("output_file"), "output_file")
            return ["codeql", "database", "analyze", "--no-download",
                    "--format=sarifv2.1.0", f"--output={output_file}", "--",
                    str(database), str(query_pack)]
        if self.spec.key == "semgrep":
            rules = _inside_path(root, cfg.get("rules_file"), "rules_file")
            return ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check",
                    "--config", str(rules), str(root)]
        if self.spec.key == "slither":
            contract = _inside_path(root, cfg.get("contract"), "contract")
            if contract.suffix.lower() != ".sol":
                raise ValidationError("Slither local input must be a Solidity source file")
            return ["slither", str(contract), "--json", "-"]
        if self.spec.key == "foundry":
            _validate_foundry_project(root)
            return ["forge", "test", "--root", str(root), "--offline", "--json"]
        if self.spec.key == "echidna":
            contract = _inside_path(root, cfg.get("contract"), "contract")
            return ["echidna", str(contract), "--format", "json"]
        if self.spec.key == "mythril":
            contract = _inside_path(root, cfg.get("contract"), "contract")
            return ["myth", "analyze", str(contract), "-o", "json"]
        raise ValidationError(f"No source-analysis command is defined for {self.spec.name}")

    def _execute(self, source_path: Path, config: dict[str, Any], timeout: int) -> ToolResult:
        from bbf.models import utc_now

        if not 1 <= timeout <= 1800:
            raise ValidationError("Tool timeout must be between 1 and 1800 seconds")
        cwd = source_path.resolve(strict=True)
        command = self.command(cwd, config)
        started = utc_now()
        try:
            process = _invoke(self.runner, command, cwd=str(cwd), timeout=timeout,
                              env=_safe_environment())
            stdout = process.stdout[:OUTPUT_LIMIT]
            stderr = process.stderr[:OUTPUT_LIMIT]
            status = "completed" if process.returncode == 0 else "failed"
            output: dict[str, Any]
            try:
                parsed = json.loads(stdout) if stdout.strip() else {"stdout": ""}
                output = parsed if isinstance(parsed, dict) else {"result": parsed}
            except json.JSONDecodeError:
                output = {"stdout": stdout}
            output["stderr"] = _redact(stderr)
            if self.spec.key == "codeql" and process.returncode == 0:
                output_path = Path(next(item.partition("=")[2] for item in command
                                        if item.startswith("--output=")))
                if not output_path.is_file():
                    return ToolResult(self.spec.key, "failed", process.returncode, started,
                                      utc_now(), tuple(command), output,
                                      "CodeQL completed without creating the configured SARIF output")
                size = output_path.stat().st_size
                if size <= OUTPUT_LIMIT:
                    try:
                        output["analysis_results"] = json.loads(
                            output_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError) as exc:
                        output["sarif_error"] = _redact(str(exc))
                else:
                    digest = hashlib.sha256()
                    with output_path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(64 * 1024), b""):
                            digest.update(chunk)
                    output["analysis_results"] = {
                        "artifact": str(output_path), "bytes": size,
                        "sha256": digest.hexdigest(), "structured_output_truncated": True,
                    }
            return ToolResult(self.spec.key, status, process.returncode, started, utc_now(),
                              tuple(command), _redact_value(output),
                              None if process.returncode == 0 else f"Tool exited {process.returncode}")
        except subprocess.TimeoutExpired as exc:
            stdout = _as_text(exc.stdout)[:OUTPUT_LIMIT]
            stderr = _as_text(exc.stderr)[:OUTPUT_LIMIT]
            return ToolResult(self.spec.key, "timeout", None, started, utc_now(), tuple(command),
                              {"stdout": _redact(stdout), "stderr": _redact(stderr)},
                              f"Timed out after {timeout} seconds")
        except OSError as exc:
            return ToolResult(self.spec.key, "error", None, started, utc_now(), tuple(command), {},
                              _redact(str(exc)))


class ExecutionManager:
    def __init__(self, settings: Settings, snapshots: ScopeSnapshots,
                 runner: ToolRunner | None = None) -> None:
        self.settings = settings
        self.snapshots = snapshots
        self.runner = runner
        self.path = settings.workspace / "tools.json"

    def inventory(self, check: bool = False, tool: str | None = None) -> list[dict[str, Any]]:
        config = self._read_config()
        keys = [tool] if tool else list(TOOL_SPECS)
        result = []
        for key in keys:
            spec = self._spec(key)
            row = {"key": key, "name": spec.name, "purpose": spec.purpose,
                   "mode": spec.mode, "enabled": bool(config.get(key, {}).get("enabled", False)),
                   "execution_supported": spec.execution_supported,
                   "installation_reference": spec.installation_url}
            if check:
                row.update(ToolAdapter(spec, self.runner).availability())
            result.append(row)
        return result

    def configure(self, tool: str, config: dict[str, Any]) -> dict[str, Any]:
        adapter = ToolAdapter(self._spec(tool), self.runner)
        clean = adapter.validate_config(config)
        values = self._read_config()
        entry = values.setdefault(tool, {"enabled": False, "config": {}})
        entry["config"] = clean
        self._write_config(values)
        return {"tool": tool, "enabled": entry["enabled"], "config": clean}

    def enable(self, tool: str, enabled: bool) -> dict[str, Any]:
        self._spec(tool)
        values = self._read_config()
        entry = values.setdefault(tool, {"enabled": False, "config": {}})
        entry["enabled"] = enabled
        self._write_config(values)
        return {"tool": tool, "enabled": enabled}

    def preview(self, tool: str, policy_id: str, snapshot_id: str, snapshot_hash: str,
                target: dict[str, str], source_path: Path | None = None,
                action: str = "source-analysis",
                config_override: dict[str, Any] | None = None) -> dict[str, Any]:
        spec = self._spec(tool)
        if not isinstance(target, dict):
            raise ValidationError("Execution target must contain an asset type and value")
        target_type, raw_target = target.get("type"), target.get("value")
        if not isinstance(target_type, str) or not isinstance(raw_target, str):
            raise ValidationError("Execution target must contain an asset type and value")
        target_value = validate_scope_asset(target_type, raw_target)
        target = {"type": target_type, "value": target_value}
        view = self.snapshots.show(policy_id, snapshot_id)
        if view["snapshot_sha256"] != snapshot_hash:
            raise SafetyError("Execution snapshot hash does not match the approved snapshot")
        if view["scope_approval_state"] != "approved":
            raise SafetyError("Scope snapshot requires complete scope-acceptance approval")
        if target not in view["authorized_targets"]:
            raise SafetyError("Execution target is not an exact approved snapshot target")
        config = self._read_config().get(tool, {})
        if not config.get("enabled"):
            raise SafetyError(f"{spec.name} adapter is disabled; explicitly enable it first")
        required_action = "source-analysis" if spec.mode == "source" else "active-production"
        if action != required_action:
            raise SafetyError(f"{spec.name} requires the {required_action} approval action")
        if not self.snapshots.is_authorized(policy_id, snapshot_id, snapshot_hash,
                                            required_action, target["type"], target["value"]):
            raise SafetyError(f"No current {required_action} approval for this exact target")
        result: dict[str, Any] = {"tool": tool, "target": target,
                                  "snapshot_sha256": snapshot_hash,
                                  "approval_action": required_action,
                                  "execution_supported": spec.execution_supported,
                                  "enabled": True, "status": "preview_only"}
        if spec.mode == "web":
            result["notice"] = "Web-tool execution is not implemented in Phase 4; no target request is made."
            return result
        if source_path is None:
            raise ValidationError("A local repository path is required for source analysis")
        path = source_path.resolve(strict=True)
        if not path.is_dir() or _repository_origin(path) != _normalize_repository(target["value"]):
            raise SafetyError("Local repository origin does not exactly match the approved repository target")
        adapter_config = config_override if config_override is not None else config.get("config", {})
        command = ToolAdapter(spec, self.runner).command(path, adapter_config)
        result["status"] = "ready_for_execution"
        result["command"] = command
        result["notice"] = "Execution is local-source-only and requires this explicit preview/approval path."
        return result

    def execute(self, tool: str, policy_id: str, snapshot_id: str, snapshot_hash: str,
                target: dict[str, str], source_path: Path, timeout: int = 300,
                action: str = "source-analysis",
                config_override: dict[str, Any] | None = None) -> ToolResult:
        preview = self.preview(tool, policy_id, snapshot_id, snapshot_hash, target,
                               source_path, action, config_override)
        if preview["status"] != "ready_for_execution":
            raise SafetyError("This adapter is preview-only and cannot be executed")
        spec = self._spec(tool)
        command = preview["command"]
        from bbf.models import utc_now

        started = utc_now()
        self._audit_execution(tool, target, snapshot_hash, command, "started",
                              parameters={"timeout_seconds": timeout})
        result = ToolAdapter(spec, self.runner)._execute(
            source_path.resolve(), (config_override if config_override is not None else
                                    self._read_config()[tool].get("config", {})), timeout)
        self._audit_execution(tool, target, snapshot_hash, command, result.status,
                              result.exit_code, result.error,
                              {"timeout_seconds": timeout,
                               "output_sha256": hashlib.sha256(
                                   json.dumps(result.output, sort_keys=True).encode("utf-8")
                               ).hexdigest()})
        return ToolResult(result.tool, result.status, result.exit_code, started,
                          result.finished_at, result.command, result.output, result.error)

    def _audit_execution(self, tool: str, target: dict[str, str], snapshot_hash: str,
                         command: list[str], status: str, exit_code: int | None = None,
                         error: str | None = None,
                         parameters: dict[str, Any] | None = None) -> None:
        from bbf.models import utc_now

        self.settings.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.settings.workspace / "tool-executions.jsonl"
        event = {"timestamp": utc_now(),
                 "tool": tool, "target": target, "snapshot_sha256": snapshot_hash,
                 "command": [_redact(item) for item in command], "status": status,
                 "parameters": parameters or {}, "exit_code": exit_code,
                 "error": _redact(error or "") or None}
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def _read_config(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            result = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Cannot read tool configuration: {exc}") from exc
        if not isinstance(result, dict):
            raise ValidationError("Tool configuration file must contain a JSON object")
        return result

    def _write_config(self, config: dict[str, Any]) -> None:
        self.settings.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(config, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def _spec(tool: str) -> ToolSpec:
        try:
            return TOOL_SPECS[tool]
        except KeyError as exc:
            raise ValidationError(f"Unknown tool {tool!r}; choose from {sorted(TOOL_SPECS)}") from exc


def _inside_path(root: Path, raw: str | None, name: str) -> Path:
    if raw is None:
        raise ValidationError(f"Tool configuration requires {name}")
    path = (root / raw).resolve(strict=True)
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise SafetyError(f"Configured {name} must remain inside the approved repository") from exc
    return path


def _new_output_path(root: Path, raw: str | None, name: str) -> Path:
    if raw is None:
        raise ValidationError(f"Tool configuration requires {name}")
    path = (root / raw).resolve(strict=False)
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise SafetyError(f"Configured {name} must remain inside the approved repository") from exc
    if path.suffix.lower() != ".sarif" or path.exists() or not path.parent.is_dir():
        raise ValidationError("CodeQL output_file must be a new .sarif path in an existing repository directory")
    return path


def _validate_foundry_project(root: Path) -> None:
    config = root / "foundry.toml"
    if not config.exists():
        return
    try:
        parsed = tomllib.loads(config.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValidationError(f"Cannot validate foundry.toml: {exc}") from exc
    profiles = parsed.get("profile", {})
    if isinstance(profiles, dict) and any(
        isinstance(options, dict) and options.get("ffi") is True
        for options in profiles.values()
    ):
        raise SafetyError("Foundry projects enabling FFI are blocked by the local analysis adapter")


def _repository_origin(path: Path) -> str | None:
    config_path = path / ".git" / "config"
    if not config_path.is_file():
        return None
    try:
        content = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read_string(content)
        origin = config.get('remote "origin"', "url", fallback=None)
    except configparser.Error:
        return None
    return _normalize_repository(origin) if origin else None


def _normalize_repository(value: str) -> str:
    normalized = value.strip().removesuffix(".git").rstrip("/")
    if normalized.startswith("git@") and ":" in normalized:
        host, path = normalized[4:].split(":", 1)
        normalized = f"https://{host}/{path}"
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(normalized)
    except ValueError:
        return ""
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return normalized
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return normalized
    authority = f"{hostname}:{port}" if port else hostname
    return f"{authority}{parsed.path.removesuffix('.git').rstrip('/')}"


def _safe_environment() -> dict[str, str]:
    allowed = {"PATH", "TMPDIR", "LANG", "LC_ALL", "SYSTEMROOT"}
    environment = {key: value for key, value in os.environ.items()
                   if key in allowed and not any(secret in key.lower()
                                                 for secret in ("token", "secret", "password", "key"))}
    environment["FOUNDRY_OFFLINE"] = "1"
    environment["DAPP_OFFLINE"] = "1"
    environment["HOME"] = environment.get("TMPDIR", "/tmp")
    return environment


def _redact(value: str) -> str:
    return SECRET_RE.sub(r"\1\2[REDACTED]", value)


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return _redact(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        sensitive = ("token", "password", "secret", "credential", "key", "authorization")
        return {key: "[REDACTED]" if any(term in key.lower() for term in sensitive)
                else _redact_value(item) for key, item in value.items()}
    return value


def _as_text(value: str | bytes | None) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def _invoke(runner: ToolRunner | None, command: list[str], *, timeout: float,
            cwd: str | None = None, env: dict[str, str] | None = None
            ) -> subprocess.CompletedProcess[str]:
    if runner is not None:
        return runner(command, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                      check=False, env=env)

    process = subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, start_new_session=True)
    output = bytearray()
    errors = bytearray()

    def drain(stream: Any, buffer: bytearray) -> None:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            remaining = OUTPUT_LIMIT - len(buffer)
            if remaining > 0:
                buffer.extend(chunk[:remaining])

    assert process.stdout is not None and process.stderr is not None
    stdout_thread = threading.Thread(target=drain, args=(process.stdout, output), daemon=True)
    stderr_thread = threading.Thread(target=drain, args=(process.stderr, errors), daemon=True)
    stdout_thread.start()
    stderr_thread.start()
    try:
        process.wait(timeout=timeout)
    except KeyboardInterrupt:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        stdout_thread.join(timeout=2)
        stderr_thread.join(timeout=2)
        raise
    except subprocess.TimeoutExpired as exc:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        stdout_thread.join(timeout=2)
        stderr_thread.join(timeout=2)
        raise subprocess.TimeoutExpired(command, timeout, output=bytes(output),
                                         stderr=bytes(errors)) from exc
    stdout_thread.join(timeout=2)
    stderr_thread.join(timeout=2)
    return subprocess.CompletedProcess(command, process.returncode,
                                        bytes(output).decode("utf-8", errors="replace"),
                                        bytes(errors).decode("utf-8", errors="replace"))

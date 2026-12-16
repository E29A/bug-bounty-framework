"""Approval-bound, local source-analysis assessment pipeline."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from bbf.errors import SafetyError, ValidationError
from bbf.evidence import append_evidence
from bbf.findings import FindingRegistry
from bbf.jobs import JobEngine, TaskDefinition
from bbf.models import utc_now
from bbf.tools import (ExecutionManager, TOOL_SPECS, ToolAdapter,
                       _inside_path, _normalize_repository, _repository_origin, _redact_value)

AUTO_TOOLS = {"codeql", "semgrep", "slither", "foundry", "echidna", "mythril"}


class AssessmentPipeline:
    """Creates immutable plans and executes their approved tool chain via workers."""

    def __init__(self, engine: JobEngine, manager: ExecutionManager | None = None) -> None:
        self.engine = engine
        self.database = engine.database
        self.manager = manager or ExecutionManager(engine.settings, engine.snapshots)
        engine.handlers["assessment_tool"] = self.execute_task

    def plan(self, job_id: str, source_path: Path,
             selected_tools: list[str] | None = None) -> dict[str, Any]:
        job = self.engine.store.get(job_id)
        self._verify_job(job)
        with self.database.connect() as connection:
            approved = connection.execute("SELECT 1 FROM assessment_plans WHERE job_id=? "
                                          "AND state IN ('approved','running','completed') LIMIT 1",
                                          (job_id,)).fetchone()
        if approved or any(task["task_type"] == "assessment_tool" for task in job["tasks"]):
            raise SafetyError("This job already has an approved assessment plan")
        root = source_path.resolve(strict=True)
        if not root.is_dir():
            raise ValidationError("Assessment source must be a local repository directory")
        snapshot = self.engine.snapshots.load(job["policy_id"], job["snapshot_id"])["snapshot"]
        repositories = [target for target in snapshot["targets"] if target["type"] == "repository"]
        if len(repositories) != 1:
            raise SafetyError("Assessment requires exactly one approved repository target")
        target = repositories[0]
        if _repository_origin(root) != _normalize_repository(target["value"]):
            raise SafetyError("Local repository origin does not match the approved repository target")
        files = _project_files(root)
        solidity = sorted(path for path in files if path.suffix.lower() == ".sol")
        foundry_path = root / "foundry.toml"
        if foundry_path.is_symlink() and not _is_within(foundry_path.resolve(), root):
            raise SafetyError("foundry.toml cannot link outside the approved repository")
        foundry = foundry_path.is_file()
        echidna_properties = any(path.stat().st_size <= 4 * 1024 * 1024
                                 and "echidna_" in path.read_text(encoding="utf-8", errors="ignore")
                                 for path in solidity)
        compatible = {"codeql", "semgrep"}
        rationale = {"codeql": "general source repository", "semgrep": "general source repository"}
        if solidity:
            compatible.update({"slither", "mythril"})
            rationale.update({"slither": "Solidity source detected", "mythril": "Solidity source detected"})
            if foundry:
                compatible.add("foundry")
                rationale["foundry"] = "foundry.toml detected"
            if echidna_properties:
                compatible.add("echidna")
                rationale["echidna"] = "Solidity echidna_ property detected"
        selection_explicit = selected_tools is not None
        if selected_tools is None:
            requested = sorted(compatible)
        else:
            requested = list(dict.fromkeys(selected_tools))
            unknown = set(requested) - AUTO_TOOLS
            if unknown:
                raise ValidationError(f"Unsupported automatic assessment tool(s): {sorted(unknown)}")
            incompatible = set(requested) - compatible
            if incompatible:
                raise SafetyError(f"Incompatible tool selection for this repository: {sorted(incompatible)}")
        inventory = {key: self.manager.inventory(check=True, tool=key)[0] for key in AUTO_TOOLS}
        enabled = self.manager._read_config()
        tools: list[dict[str, Any]] = []
        candidate_rows: list[dict[str, Any]] = []
        usable: set[str] = set()
        for tool in sorted(compatible):
            status = inventory[tool]
            entry = enabled.get(tool, {})
            config_error = None
            try:
                tool_config = dict(ToolAdapter(TOOL_SPECS[tool]).validate_config(entry.get("config", {})))
                if tool == "codeql":
                    if not {"database", "query_pack"}.issubset(tool_config):
                        raise ValidationError("CodeQL requires database and query_pack configuration")
                    _inside_path(root, tool_config["database"], "database")
                    _inside_path(root, tool_config["query_pack"], "query_pack")
                    output = Path(".bbf-assessment-output") / job_id / tool / "results.sarif"
                    tool_config["output_file"] = output.as_posix()
                if tool == "semgrep" and "rules_file" not in tool_config:
                    raise ValidationError("Semgrep requires a local rules_file configuration")
                if tool in {"slither", "mythril", "echidna"} and "contract" not in tool_config:
                    raise ValidationError("A Solidity contract input is required")
                if tool != "codeql":
                    ToolAdapter(TOOL_SPECS[tool]).command(root, tool_config)
            except (ValidationError, SafetyError, OSError) as exc:
                config_error = str(exc)
            availability = {"available": status.get("available", False),
                            "version": status.get("version"), "error": status.get("error")}
            selectable = bool(status.get("available")) and bool(entry.get("enabled")) and config_error is None
            if selectable:
                usable.add(tool)
            candidate_rows.append({"name": tool, "compatible": True, "reason": rationale[tool],
                          "enabled": bool(entry.get("enabled", False)),
                          "available": availability["available"],
                          "version": availability["version"], "availability_error": availability["error"],
                          "configuration": tool_config, "configuration_error": config_error,
                          "selectable": selectable, "selected": tool in requested})
        if not selection_explicit:
            requested = sorted(usable)
            for item in candidate_rows:
                item["selected"] = item["name"] in usable
        unavailable = set(requested) - usable
        if unavailable:
            raise SafetyError("Selected tools must be available, configured, and explicitly enabled: "
                              + ", ".join(sorted(unavailable)))
        tools = [item for item in candidate_rows if item["selected"]]
        body = {"job_id": job_id, "program_id": job["program_id"], "policy_id": job["policy_id"],
                "snapshot_id": job["snapshot_id"], "snapshot_hash": job["snapshot_hash"],
                "target": target, "source_path": str(root),
                "project_type": "solidity" if solidity else "source_repository",
                "tools": tools, "candidates": candidate_rows, "created_at": utc_now()}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        plan_hash = hashlib.sha256(canonical.encode()).hexdigest()
        plan_id = str(uuid4())
        with self.database.connect() as connection:
            connection.execute("INSERT INTO assessment_plans(plan_id,job_id,plan_hash,snapshot_hash,plan_json,state,created_at) "
                               "VALUES(?,?,?,?,?,'draft',?)",
                               (plan_id, job_id, plan_hash, job["snapshot_hash"], canonical, utc_now()))
        return {"plan_id": plan_id, "plan_hash": plan_hash, "state": "draft", **body,
                "notice": "Candidate plan only. No tool ran; approve the exact plan before execution."}

    def approve(self, job_id: str, plan_hash: str, approver: str) -> dict[str, Any]:
        if not approver.strip():
            raise ValidationError("Approver identity is required")
        job = self.engine.store.get(job_id)
        self._verify_job(job)
        if job["state"] != "pending":
            raise SafetyError("Only a pending job can receive assessment approval")
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM assessment_plans WHERE job_id=? AND plan_hash=?",
                                     (job_id, plan_hash)).fetchone()
            if row is None:
                self._approval_event(connection, job_id, plan_hash, job["snapshot_hash"], [],
                                     approver, "rejected")
                raise SafetyError("Assessment plan or exact plan hash does not exist")
            if hashlib.sha256(row["plan_json"].encode("utf-8")).hexdigest() != row["plan_hash"]:
                raise SafetyError("Stored assessment plan content does not match its hash")
            plan = json.loads(row["plan_json"])
            if plan["snapshot_hash"] != job["snapshot_hash"]:
                raise SafetyError("Assessment plan snapshot hash does not match its job")
            tools = [item["name"] for item in plan["tools"]]
            if not tools:
                raise ValidationError("Assessment plan has no selected tools; configure an available compatible tool first")
            # This is an append-only approval record bound to the complete plan.
            self._approval_event(connection, job_id, plan_hash, job["snapshot_hash"], tools,
                                 approver, "approved")
            connection.execute("UPDATE assessment_plans SET state='approved' WHERE plan_id=?", (row["plan_id"],))
        tasks = self.engine.store.get(job_id)["tasks"]
        if any(task["task_type"] == "assessment_tool" for task in tasks):
            raise SafetyError("Assessment tasks already exist for this job")
        previous = tasks[-1]["name"] if tasks else None
        definitions = []
        for tool in tools:
            name = f"assess_{tool}"
            definitions.append(TaskDefinition(name, "assessment_tool",
                                              (previous,) if previous else (), 0))
            previous = name
        self.engine.store.append_tasks(job_id, definitions)
        return {"job_id": job_id, "plan_hash": plan_hash, "snapshot_hash": job["snapshot_hash"],
                "approved_tools": tools, "approver": approver, "state": "approved"}

    def execute_task(self, context: Any) -> dict[str, Any]:
        job = self.engine.store.get(context.job["job_id"])
        self._verify_job(job)
        with self.database.connect() as connection:
            active = next((task for task in job["tasks"] if task["task_type"] == "assessment_tool"
                           and task["state"] == "running"), None)
            if active is None:
                raise SafetyError("No claimed assessment tool task exists")
            tool = active["name"].removeprefix("assess_")
            plan_row = connection.execute("SELECT * FROM assessment_plans WHERE job_id=? AND state IN ('approved','running') "
                                           "ORDER BY created_at DESC LIMIT 1", (job["job_id"],)).fetchone()
            if plan_row is None:
                raise SafetyError("No approved execution plan exists")
            approvals = connection.execute("SELECT * FROM assessment_approvals WHERE job_id=? AND plan_hash=? "
                                            "AND snapshot_hash=? AND decision='approved' ORDER BY timestamp DESC",
                                           (job["job_id"], plan_row["plan_hash"], job["snapshot_hash"])).fetchall()
            plan = json.loads(plan_row["plan_json"])
            if hashlib.sha256(plan_row["plan_json"].encode("utf-8")).hexdigest() != plan_row["plan_hash"]:
                raise SafetyError("Stored assessment plan content does not match its hash")
            if not approvals or json.loads(approvals[-1]["tools_json"]) != [x["name"] for x in plan["tools"]]:
                raise SafetyError("Complete plan approval is missing or mismatched")
            selected = next((item for item in plan["tools"] if item["name"] == tool), None)
            if selected is None:
                raise SafetyError("Task tool is not in the approved plan")
            current_tool = self.manager.inventory(check=True, tool=tool)[0]
            if not current_tool.get("available"):
                raise SafetyError(f"Approved tool {tool} is no longer available")
            if selected.get("version") != current_tool.get("version"):
                raise SafetyError(f"Approved {tool} version changed; create and approve a new plan")
            duplicate = connection.execute("SELECT run_id,status FROM assessment_runs WHERE plan_hash=? AND tool=?",
                                          (plan_row["plan_hash"], tool)).fetchone()
            if duplicate:
                raise SafetyError("This tool already has an execution record for the approved plan")
            connection.execute("UPDATE assessment_plans SET state='running' WHERE plan_id=?", (plan_row["plan_id"],))
        source_root = Path(plan["source_path"]).resolve(strict=True)
        if (str(source_root) != plan["source_path"]
                or _repository_origin(source_root) != _normalize_repository(plan["target"]["value"])):
            raise SafetyError("Approved local repository path or origin changed after plan approval")
        _project_files(source_root)
        if tool == "codeql":
            (source_root / selected["configuration"]["output_file"]).parent.mkdir(
                parents=True, exist_ok=True, mode=0o700)
        run_id = str(uuid4())
        raw_dir = self.engine.settings.workspace / "assessment-results" / job["job_id"] / tool
        raw_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw_path = raw_dir / f"{run_id}.json"
        version = selected.get("version")
        timestamp = utc_now()
        with self.database.connect() as connection:
            connection.execute("INSERT INTO assessment_runs VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                               (run_id, job["job_id"], plan_row["plan_hash"], tool, version,
                                "running", timestamp, timestamp, str(raw_path), "", "{}"))
        try:
            result = self.manager.execute(tool, job["policy_id"], job["snapshot_id"], job["snapshot_hash"],
                                          plan["target"], Path(plan["source_path"]),
                                          action="source-analysis",
                                          config_override=selected["configuration"])
        except Exception as exc:
            with self.database.connect() as connection:
                connection.execute("UPDATE assessment_runs SET status='failed',finished_at=?,result_json=? "
                                   "WHERE run_id=?", (utc_now(), json.dumps(_redact_value({"error": str(exc)})), run_id))
            raise
        raw = json.dumps({"output": _redact_value(result.output),
                          "status": result.status, "error": result.error}, sort_keys=True)
        descriptor = os.open(raw_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(raw)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        evidence = append_evidence(self.engine.settings.workspace / "evidence.jsonl",
                                   f"tool:{tool}", f"Raw {tool} result; status={result.status}",
                                   plan["target"]["value"], raw)
        normalized = normalize_findings(tool, version, result.output,
                                        {"job_id": job["job_id"], "plan_hash": plan_row["plan_hash"],
                                         "snapshot_hash": job["snapshot_hash"], "run_id": run_id,
                                         "raw_sha256": digest}, evidence.id)
        with self.database.connect() as connection:
            connection.execute("UPDATE assessment_runs SET status=?,started_at=?,finished_at=?,"
                               "raw_sha256=?,result_json=? WHERE run_id=?",
                               (result.status, result.started_at, result.finished_at, digest,
                                json.dumps({"exit_code": result.exit_code, "error": result.error},
                                           sort_keys=True), run_id))
            for finding in normalized:
                connection.execute("INSERT INTO assessment_findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                   (finding["finding_id"], run_id, tool, version, finding["title"],
                                    finding["description"], finding["severity"], finding["file"],
                                    finding["location"], evidence.id, finding["confidence"],
                                    "unverified", json.dumps(finding["provenance"], sort_keys=True)))
        FindingRegistry(self.engine.settings, self.database).sync_run(run_id)
        if result.status != "completed":
            raise SafetyError(f"{tool} execution ended with status {result.status}; inspect its stored output and logs")
        return {"run_id": run_id, "tool": tool, "status": result.status,
                "version": version, "raw_path": str(raw_path), "raw_sha256": digest,
                "finding_count": len(normalized), "evidence_id": evidence.id}

    def status(self, job_id: str) -> dict[str, Any]:
        job = self.engine.store.get(job_id)
        with self.database.connect() as connection:
            plan = connection.execute("SELECT plan_hash,state,created_at FROM assessment_plans WHERE job_id=? "
                                      "ORDER BY created_at DESC LIMIT 1", (job_id,)).fetchone()
            runs = connection.execute("SELECT run_id,tool,version,status,started_at,finished_at,raw_path,raw_sha256 "
                                      "FROM assessment_runs WHERE job_id=? ORDER BY started_at", (job_id,)).fetchall()
        plan_view = dict(plan) if plan else None
        if plan_view and job["state"] in {"completed", "failed", "cancelled"}:
            plan_view["state"] = job["state"]
        return {"job_id": job_id, "job_state": job["state"], "tasks": job["tasks"],
                "plan": plan_view, "runs": [dict(row) for row in runs]}

    def results(self, job_id: str) -> dict[str, Any]:
        status = self.status(job_id)
        registry = FindingRegistry(self.engine.settings, self.database)
        registry.sync_all()
        with self.database.connect() as connection:
            findings = connection.execute(
                "SELECT g.*,g.affected_file AS file,a.validation_status FROM finding_registry g "
                "JOIN assessment_findings a ON a.finding_id=g.source_finding_id "
                "JOIN assessment_runs r ON r.run_id=g.run_id WHERE r.job_id=? ORDER BY g.created_at,g.finding_id",
                (job_id,)).fetchall()
        confirmed = sum(row["status"] == "confirmed" for row in findings)
        return {**status, "findings": [{**dict(row), "provenance": json.loads(row["provenance_json"])}
                                        for row in findings],
                "summary": {"tools_run": len(status["runs"]), "findings": len(findings),
                            "confirmed_findings": confirmed}}

    def _verify_job(self, job: dict[str, Any]) -> None:
        binding = self.engine.registry.current_binding(job["program_id"], job["snapshot_id"],
                                                       job["snapshot_hash"])
        view = self.engine.snapshots.show(job["policy_id"], job["snapshot_id"])
        if (binding["policy_id"] != job["policy_id"] or view["snapshot_sha256"] != job["snapshot_hash"]
                or view["scope_approval_state"] != "approved"):
            raise SafetyError("Job approved scope snapshot is missing, changed, or revoked")

    @staticmethod
    def _approval_event(connection: Any, job_id: str, plan_hash: str, snapshot_hash: str,
                        tools: list[str], approver: str, decision: str) -> None:
        connection.execute("INSERT INTO assessment_approvals VALUES(?,?,?,?,?,?,?,?)",
                           (str(uuid4()), job_id, plan_hash, snapshot_hash,
                            json.dumps(tools, sort_keys=True), approver, decision, utc_now()))


def normalize_findings(tool: str, version: str | None, output: dict[str, Any],
                       provenance: dict[str, Any], evidence_ref: str) -> list[dict[str, Any]]:
    """Normalize common JSON result formats; all generated findings remain unverified."""
    items: list[dict[str, Any]] = []
    if tool == "semgrep":
        items = output.get("results", []) if isinstance(output.get("results"), list) else []
    elif tool == "slither":
        detector = output.get("results", {}).get("detectors", []) if isinstance(output.get("results"), dict) else []
        items = detector if isinstance(detector, list) else []
    elif tool == "mythril":
        raw = output.get("issues", [])
        items = raw if isinstance(raw, list) else []
    elif tool == "echidna":
        raw = output.get("tests", [])
        items = raw if isinstance(raw, list) else []
    elif tool == "foundry":
        raw = output.get("test_results", [])
        items = raw if isinstance(raw, list) else []
    elif tool == "codeql":
        sarif = output.get("analysis_results", {})
        for run in sarif.get("runs", []) if isinstance(sarif, dict) else []:
            items.extend(run.get("results", []))
    findings: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        location = item.get("location", {})
        if not isinstance(location, dict):
            location = {}
        if not location and isinstance(item.get("locations"), list) and item["locations"]:
            first = item["locations"][0]
            location = first.get("physicalLocation", {}) if isinstance(first, dict) else {}
        if isinstance(location, dict) and "physicalLocation" in location:
            location = location.get("physicalLocation", {})
        artifact = location.get("artifactLocation", {}) if isinstance(location, dict) else {}
        region = location.get("region", {}) if isinstance(location, dict) else {}
        if not isinstance(artifact, dict):
            artifact = {}
        if not isinstance(region, dict):
            region = {}
        if tool == "semgrep":
            artifact = {"uri": item.get("path")}
            region = item.get("start", {})
        extra = item.get("extra", {}) if isinstance(item.get("extra"), dict) else {}
        severity = str(item.get("severity", item.get("level", extra.get("severity", "unclassified")))).lower()
        if severity not in {"critical", "high", "medium", "low", "warning", "error", "note"}:
            severity = "unclassified"
        title_obj = item.get("check_id", item.get("ruleId", item.get("check", item.get("swc-id", item.get("title", "Tool result")))))
        message = item.get("message", {})
        description = message.get("text", "") if isinstance(message, dict) else str(message)
        if not description:
            description = extra.get("message", item.get("description", item.get("status", "")))
        normalized = {"finding_id": str(uuid4()), "tool": tool, "version": version,
                      "title": str(title_obj)[:500], "description": str(description)[:4000],
                      "severity": severity, "file": artifact.get("uri") if isinstance(artifact, dict) else None,
                      "location": str(region.get("startLine")) if isinstance(region, dict) and region.get("startLine") else None,
                      "evidence_ref": evidence_ref, "confidence": str(extra.get("confidence", "unclassified")),
                      "provenance": {**provenance, "tool": tool, "tool_version": version}}
        findings.append(normalized)
    return findings


def _project_files(root: Path) -> list[Path]:
    files: list[Path] = []
    inspected = 0
    for current, directories, names in os.walk(root, topdown=True, followlinks=False):
        base = Path(current)
        for name in list(directories):
            inspected += 1
            if inspected > 100_000:
                raise ValidationError("Repository has too many filesystem entries for safe planning")
            path = base / name
            if path.is_symlink():
                if not _is_within(path.resolve(), root):
                    raise SafetyError(f"Repository symlink escapes the approved checkout: {path.relative_to(root)}")
                directories.remove(name)
            elif name == ".git" or name.startswith("."):
                directories.remove(name)
        for name in names:
            inspected += 1
            if inspected > 100_000:
                raise ValidationError("Repository has too many filesystem entries for safe planning")
            path = base / name
            if name.startswith("."):
                continue
            if path.is_symlink():
                if not _is_within(path.resolve(), root):
                    raise SafetyError(f"Repository symlink escapes the approved checkout: {path.relative_to(root)}")
                continue
            if path.is_file():
                files.append(path)
    return files


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True

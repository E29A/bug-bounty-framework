"""Small SQLite state store shared by the program registry and job engine."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from bbf.policy.repository import _secure_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    program_url TEXT NOT NULL,
    platform TEXT,
    status TEXT NOT NULL CHECK(status IN ('active','paused','archived')),
    metadata_json TEXT NOT NULL,
    review_required INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_versions (
    policy_version_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    version_number INTEGER NOT NULL,
    policy_id TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    source_url TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    content_changed INTEGER NOT NULL,
    UNIQUE(program_id, version_number),
    UNIQUE(program_id, policy_id)
);
CREATE TABLE IF NOT EXISTS scope_bindings (
    binding_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    policy_version_id TEXT NOT NULL REFERENCES policy_versions(policy_version_id),
    policy_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    UNIQUE(program_id, policy_version_id, snapshot_id)
);
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    policy_version_id TEXT NOT NULL REFERENCES policy_versions(policy_version_id),
    policy_id TEXT NOT NULL,
    scope_binding_id TEXT NOT NULL REFERENCES scope_bindings(binding_id),
    snapshot_id TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','running','paused','completed','failed','cancelled','awaiting_approval')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    runner_pid INTEGER,
    error TEXT
);
CREATE TABLE IF NOT EXISTS job_tasks (
    task_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    name TEXT NOT NULL,
    task_type TEXT NOT NULL,
    dependencies_json TEXT NOT NULL,
    retry_limit INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK(state IN ('pending','running','completed','failed','skipped')),
    result_json TEXT,
    error TEXT,
    UNIQUE(job_id, name),
    UNIQUE(job_id, ordinal)
);
CREATE TABLE IF NOT EXISTS job_events (
    event_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    event TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_logs (
    log_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES job_tasks(task_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workers (
    worker_id TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK(state IN ('idle','running','stopping','stopped','failed')),
    started_at TEXT NOT NULL,
    heartbeat_at TEXT NOT NULL,
    stopped_at TEXT,
    current_lease_key TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS worker_task_leases (
    idempotency_key TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES job_tasks(task_id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL REFERENCES workers(worker_id),
    lease_state TEXT NOT NULL CHECK(lease_state IN ('leased','completed','released','failed')),
    lease_until TEXT NOT NULL,
    created_at TEXT NOT NULL,
    renewed_at TEXT NOT NULL,
    completed_at TEXT,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_policy_program ON policy_versions(program_id, version_number);
CREATE INDEX IF NOT EXISTS idx_jobs_program ON jobs(program_id, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_job ON job_tasks(job_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_task_logs_task ON task_logs(task_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_worker_lease_expiration ON worker_task_leases(lease_state, lease_until);
CREATE INDEX IF NOT EXISTS idx_worker_job_task ON worker_task_leases(job_id, task_id);
CREATE TABLE IF NOT EXISTS assessment_plans (
    plan_id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(job_id),
    plan_hash TEXT NOT NULL, snapshot_hash TEXT NOT NULL, plan_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('draft','approved','running','completed','failed','cancelled')),
    created_at TEXT NOT NULL, UNIQUE(job_id, plan_hash)
);
CREATE TABLE IF NOT EXISTS assessment_approvals (
    approval_id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(job_id),
    plan_hash TEXT NOT NULL, snapshot_hash TEXT NOT NULL, tools_json TEXT NOT NULL,
    approver TEXT NOT NULL, decision TEXT NOT NULL, timestamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessment_runs (
    run_id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(job_id),
    plan_hash TEXT NOT NULL, tool TEXT NOT NULL, version TEXT, status TEXT NOT NULL,
    started_at TEXT NOT NULL, finished_at TEXT NOT NULL, raw_path TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL, result_json TEXT NOT NULL, UNIQUE(plan_hash, tool)
);
CREATE TABLE IF NOT EXISTS assessment_findings (
    finding_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES assessment_runs(run_id),
    tool TEXT NOT NULL, version TEXT, title TEXT NOT NULL, description TEXT NOT NULL,
    severity TEXT NOT NULL, file TEXT, location TEXT, evidence_ref TEXT,
    confidence TEXT NOT NULL, validation_status TEXT NOT NULL, provenance_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_registry (
    finding_id TEXT PRIMARY KEY,
    source_finding_id TEXT NOT NULL UNIQUE REFERENCES assessment_findings(finding_id),
    run_id TEXT NOT NULL REFERENCES assessment_runs(run_id),
    primary_finding_id TEXT REFERENCES finding_registry(finding_id),
    dedup_fingerprint TEXT NOT NULL,
    title TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL,
    severity TEXT CHECK(severity IN ('Critical','High','Medium','Low','Informational')),
    original_severity TEXT NOT NULL, severity_justification TEXT,
    confidence TEXT NOT NULL, original_confidence TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('new','duplicate','needs_review','false_positive',
                                          'accepted','confirmed','rejected')),
    tool TEXT NOT NULL, tool_version TEXT, repository TEXT, affected_file TEXT,
    location TEXT, evidence_ref TEXT, evidence_fingerprint TEXT NOT NULL,
    raw_output_path TEXT NOT NULL, raw_output_sha256 TEXT NOT NULL,
    execution_timestamp TEXT NOT NULL, provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_status ON finding_registry(status, created_at);
CREATE INDEX IF NOT EXISTS idx_finding_duplicate ON finding_registry(primary_finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_fingerprint ON finding_registry(dedup_fingerprint);
CREATE TABLE IF NOT EXISTS finding_reviews (
    review_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES finding_registry(finding_id),
    reviewer TEXT NOT NULL, action TEXT NOT NULL, notes TEXT NOT NULL,
    previous_status TEXT NOT NULL, new_status TEXT NOT NULL,
    previous_severity TEXT NOT NULL, new_severity TEXT NOT NULL,
    severity_justification TEXT, timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_finding ON finding_reviews(finding_id, timestamp);
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL REFERENCES jobs(job_id),
    program_id TEXT NOT NULL REFERENCES programs(program_id),
    snapshot_id TEXT NOT NULL,
    snapshot_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS report_revisions (
    report_id TEXT NOT NULL REFERENCES reports(report_id),
    revision INTEGER NOT NULL,
    content_fingerprint TEXT NOT NULL,
    data_json TEXT NOT NULL,
    markdown_text TEXT NOT NULL,
    json_path TEXT NOT NULL,
    markdown_path TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('draft','approved','invalidated','superseded')),
    created_at TEXT NOT NULL,
    PRIMARY KEY(report_id,revision)
);
CREATE TABLE IF NOT EXISTS report_approvals (
    approval_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    content_fingerprint TEXT NOT NULL,
    approver TEXT NOT NULL,
    reason TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    FOREIGN KEY(report_id,revision) REFERENCES report_revisions(report_id,revision)
);
CREATE TABLE IF NOT EXISTS report_events (
    event_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    event TEXT NOT NULL,
    details_json TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    FOREIGN KEY(report_id,revision) REFERENCES report_revisions(report_id,revision)
);
CREATE INDEX IF NOT EXISTS idx_report_job ON reports(job_id,created_at);
CREATE INDEX IF NOT EXISTS idx_report_revision_state ON report_revisions(report_id,state,revision);
CREATE INDEX IF NOT EXISTS idx_report_approval_revision ON report_approvals(report_id,revision,timestamp);
CREATE TABLE IF NOT EXISTS finding_authored_revisions (
    finding_id TEXT NOT NULL REFERENCES finding_registry(finding_id),
    revision INTEGER NOT NULL,
    author TEXT NOT NULL,
    impact TEXT,
    attack_scenario TEXT,
    reproduction_steps_json TEXT NOT NULL,
    reproduction_evidence_json TEXT NOT NULL,
    remediation TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(finding_id,revision)
);
CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    program_url TEXT NOT NULL,
    policy_url TEXT NOT NULL,
    policy_id TEXT,
    snapshot_id TEXT,
    snapshot_hash TEXT,
    program_id TEXT,
    job_id TEXT,
    plan_hash TEXT,
    report_id TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS workflow_events (
    event_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES workflows(workflow_id),
    event TEXT NOT NULL,
    details_json TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workflow_updated ON workflows(updated_at,workflow_id);
CREATE INDEX IF NOT EXISTS idx_finding_authored_revisions ON finding_authored_revisions(finding_id,revision);
"""


class StateDatabase:
    def __init__(self, path: Path) -> None:
        self.path = path
        _secure_dir(path.parent)
        with self.connect() as connection:
            connection.executescript(SCHEMA)
        try:
            path.chmod(0o600)
        except OSError:
            pass

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

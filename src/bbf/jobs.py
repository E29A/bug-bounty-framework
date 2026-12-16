"""Persistent offline job orchestration and recoverable sequential tasks."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable, List
from uuid import uuid4

from bbf.config import Settings
from bbf.database import StateDatabase
from bbf.errors import SafetyError, ValidationError
from bbf.models import utc_now
from bbf.planner import make_plan
from bbf.policy.snapshots import ScopeSnapshots
from bbf.registry import ProgramRegistry

JOB_STATES = {"pending", "running", "paused", "completed", "failed", "cancelled",
              "awaiting_approval"}
TRANSITIONS = {
    "pending": {"running", "paused", "cancelled", "awaiting_approval"},
    "running": {"paused", "completed", "failed", "cancelled", "awaiting_approval"},
    "paused": {"running", "cancelled", "awaiting_approval"},
    "awaiting_approval": {"running", "cancelled"},
    "failed": set(),
    "completed": set(),
    "cancelled": set(),
}
TASK_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


@dataclass(frozen=True)
class TaskDefinition:
    name: str
    task_type: str
    dependencies: tuple[str, ...] = ()
    retry_limit: int = 0


@dataclass(frozen=True)
class TaskContext:
    job: dict[str, Any]
    snapshot: dict[str, Any]
    program: dict[str, Any]


TaskHandler = Callable[[TaskContext], dict[str, Any]]


def _decode_json(value: str | None, default: Any) -> Any:
    return json.loads(value) if value is not None else default


class JobStore:
    """SQLite job/task state with transition validation and crash recovery."""

    def __init__(self, database: StateDatabase) -> None:
        self.database = database
        self.recover_interrupted()

    def create(self, binding: dict, tasks: list[TaskDefinition]) -> dict:
        self._validate_tasks(tasks)
        job_id = str(uuid4())
        timestamp = utc_now()
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO jobs(job_id,program_id,policy_version_id,policy_id,scope_binding_id,"
                "snapshot_id,snapshot_hash,state,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,'pending',?,?)",
                (job_id, binding["program_id"], binding["policy_version_id"], binding["policy_id"],
                 binding["scope_binding_id"], binding["snapshot_id"], binding["snapshot_hash"],
                 timestamp, timestamp),
            )
            for ordinal, task in enumerate(tasks):
                connection.execute(
                    "INSERT INTO job_tasks(task_id,job_id,ordinal,name,task_type,dependencies_json,"
                    "retry_limit,state) VALUES(?,?,?,?,?,?,?,'pending')",
                    (str(uuid4()), job_id, ordinal, task.name, task.task_type,
                     json.dumps(task.dependencies), task.retry_limit),
                )
            self._event(connection, job_id, "job_created", {
                "program_id": binding["program_id"], "snapshot_id": binding["snapshot_id"],
                "snapshot_hash": binding["snapshot_hash"], "task_count": len(tasks),
            })
        return self.get(job_id)

    def append_tasks(self, job_id: str, tasks: list[TaskDefinition]) -> None:
        """Append a sequential task chain to a not-yet-started job."""
        if not tasks:
            return
        job = self.get(job_id)
        if job["state"] != "pending":
            raise SafetyError("Assessment tasks can only be added to a pending job")
        existing = job["tasks"]
        definitions = [TaskDefinition(row["name"], row["task_type"],
                                      tuple(row["dependencies"]), row["retry_limit"])
                       for row in existing] + tasks
        self._validate_tasks(definitions)
        with self.database.connect() as connection:
            ordinal = len(existing)
            for task in tasks:
                connection.execute(
                    "INSERT INTO job_tasks(task_id,job_id,ordinal,name,task_type,dependencies_json,"
                    "retry_limit,state) VALUES(?,?,?,?,?,?,?,'pending')",
                    (str(uuid4()), job_id, ordinal, task.name, task.task_type,
                     json.dumps(task.dependencies), task.retry_limit),
                )
                ordinal += 1
            self._event(connection, job_id, "assessment_tasks_added",
                        {"tasks": [task.name for task in tasks]})

    @staticmethod
    def _validate_tasks(tasks: list[TaskDefinition]) -> None:
        if not tasks:
            raise ValidationError("A job requires at least one task")
        by_name = {task.name: task for task in tasks}
        if len(by_name) != len(tasks):
            raise ValidationError("Task names must be unique within a job")
        for task in tasks:
            if not TASK_NAME_RE.fullmatch(task.name):
                raise ValidationError(f"Invalid task name: {task.name}")
            if not task.task_type.strip():
                raise ValidationError("Task type cannot be empty")
            if task.retry_limit < 0 or task.retry_limit > 10:
                raise ValidationError("Task retry limit must be between 0 and 10")
            if task.name in task.dependencies:
                raise ValidationError(f"Task {task.name} cannot depend on itself")
            missing = set(task.dependencies) - set(by_name)
            if missing:
                raise ValidationError(f"Task {task.name} has unknown dependencies: {sorted(missing)}")
        visited: set[str] = set()
        visiting: set[str] = set()

        def visit(name: str) -> None:
            if name in visiting:
                raise ValidationError("Task dependencies contain a cycle")
            if name in visited:
                return
            visiting.add(name)
            for dependency in by_name[name].dependencies:
                visit(dependency)
            visiting.remove(name)
            visited.add(name)

        for name in by_name:
            visit(name)

    def get(self, job_id: str) -> dict:
        with self.database.connect() as connection:
            job = connection.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if job is None:
                raise ValidationError(f"Job {job_id} does not exist")
            tasks = connection.execute(
                "SELECT * FROM job_tasks WHERE job_id=? ORDER BY ordinal", (job_id,)
            ).fetchall()
            events = connection.execute(
                "SELECT * FROM job_events WHERE job_id=? ORDER BY timestamp,event_id", (job_id,)
            ).fetchall()
            logs = connection.execute(
                "SELECT l.* FROM task_logs l JOIN job_tasks t ON t.task_id=l.task_id "
                "WHERE t.job_id=? ORDER BY l.timestamp,l.log_id", (job_id,)
            ).fetchall()
        result = dict(job)
        result["tasks"] = [self._decode_task(task) for task in tasks]
        result["events"] = [{**dict(event), "details": json.loads(event["details_json"])}
                            for event in events]
        result["execution_logs"] = [dict(row) for row in logs]
        return result

    @staticmethod
    def _decode_task(row: sqlite3.Row) -> dict:
        task = dict(row)
        task["dependencies"] = json.loads(task.pop("dependencies_json"))
        task["result"] = _decode_json(task.pop("result_json"), None)
        return task

    def list(self, program_id: str | None = None) -> list[dict]:
        with self.database.connect() as connection:
            if program_id:
                rows = connection.execute(
                    "SELECT * FROM jobs WHERE program_id=? ORDER BY created_at", (program_id,)
                ).fetchall()
            else:
                rows = connection.execute("SELECT * FROM jobs ORDER BY created_at").fetchall()
        return [dict(row) for row in rows]

    def transition(self, job_id: str, state: str, *, runner_pid: int | None = None,
                   error: str | None = None) -> dict:
        if state not in JOB_STATES:
            raise ValidationError(f"Unknown job state: {state}")
        timestamp = utc_now()
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            job = connection.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if job is None:
                raise ValidationError(f"Job {job_id} does not exist")
            current = job["state"]
            if state not in TRANSITIONS[current]:
                raise ValidationError(f"Invalid job transition: {current} -> {state}")
            connection.execute(
                "UPDATE jobs SET state=?,updated_at=?,runner_pid=?,error=? WHERE job_id=?",
                (state, timestamp, runner_pid if state == "running" else None, error, job_id),
            )
            self._event(connection, job_id, "state_changed", {"from": current, "to": state,
                                                                "error": error})
        return self.get(job_id)

    def claim_next_task(self, job_id: str) -> dict | None:
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            job = connection.execute("SELECT state FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if job is None:
                raise ValidationError(f"Job {job_id} does not exist")
            if job["state"] != "running":
                return None
            tasks = connection.execute(
                "SELECT * FROM job_tasks WHERE job_id=? ORDER BY ordinal", (job_id,)
            ).fetchall()
            states = {task["name"]: task["state"] for task in tasks}
            for task in tasks:
                if task["state"] != "pending":
                    continue
                dependencies = json.loads(task["dependencies_json"])
                dependency_states = [states[name] for name in dependencies]
                if any(value in {"failed", "skipped"} for value in dependency_states):
                    connection.execute("UPDATE job_tasks SET state='skipped',error=? WHERE task_id=?",
                                       ("A dependency did not complete", task["task_id"]))
                    self._task_log(connection, task["task_id"], "WARNING", "Skipped: dependency failed")
                    states[task["name"]] = "skipped"
                    continue
                if all(value == "completed" for value in dependency_states):
                    connection.execute(
                        "UPDATE job_tasks SET state='running',attempts=attempts+1 WHERE task_id=? AND state='pending'",
                        (task["task_id"],),
                    )
                    claimed = connection.execute("SELECT * FROM job_tasks WHERE task_id=?",
                                                 (task["task_id"],)).fetchone()
                    self._task_log(connection, task["task_id"], "INFO",
                                   f"Started attempt {claimed['attempts']}")
                    return self._decode_task(claimed)
        return None

    def complete_task(self, task_id: str, result: dict) -> None:
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            task = connection.execute("SELECT state FROM job_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["state"] != "running":
                raise ValidationError("Task is not in the running state")
            connection.execute("UPDATE job_tasks SET state='completed',result_json=?,error=NULL WHERE task_id=?",
                               (json.dumps(result, sort_keys=True), task_id))
            self._task_log(connection, task_id, "INFO", "Completed")

    def fail_task(self, task: dict, error: str) -> bool:
        failures = task["failures"] + 1
        retry = failures <= task["retry_limit"]
        state = "pending" if retry else "failed"
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("UPDATE job_tasks SET state=?,failures=?,error=? WHERE task_id=?",
                               (state, failures, error, task["task_id"]))
            self._task_log(connection, task["task_id"], "ERROR", error)
            if retry:
                self._task_log(connection, task["task_id"], "WARNING", "Retry scheduled")
        return retry

    def finalize(self, job_id: str) -> dict | None:
        job = self.get(job_id)
        if job["state"] != "running":
            return job
        states = [task["state"] for task in job["tasks"]]
        if any(state in {"failed", "skipped"} for state in states):
            return self.transition(job_id, "failed", error="One or more tasks failed")
        if states and all(state == "completed" for state in states):
            return self.transition(job_id, "completed")
        return None

    def task_status(self, job_id: str, task_name: str | None = None) -> List[dict]:
        job = self.get(job_id)
        tasks = job["tasks"]
        if task_name is not None:
            tasks = [task for task in tasks if task["name"] == task_name]
            if not tasks:
                raise ValidationError(f"Job {job_id} has no task named {task_name}")
        return tasks

    def recover_interrupted(self) -> int:
        recovered = 0
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT * FROM jobs WHERE state='running' AND runner_pid IS NOT NULL"
            ).fetchall()
            for job in rows:
                if self._pid_is_alive(job["runner_pid"]):
                    continue
                timestamp = utc_now()
                connection.execute("UPDATE jobs SET state='paused',runner_pid=NULL,updated_at=? WHERE job_id=?",
                                   (timestamp, job["job_id"]))
                connection.execute("UPDATE jobs SET error=? WHERE job_id=?",
                                   ("Interrupted runner recovered; awaiting worker resume",
                                    job["job_id"]))
                running_tasks = connection.execute(
                    "SELECT task_id FROM job_tasks WHERE job_id=? AND state='running'",
                    (job["job_id"],),
                ).fetchall()
                for task in running_tasks:
                    connection.execute("UPDATE job_tasks SET state='pending' WHERE task_id=?",
                                       (task["task_id"],))
                    self._task_log(connection, task["task_id"], "WARNING",
                                   "Interrupted task reset to pending for recovery")
                self._event(connection, job["job_id"], "interrupted_recovered",
                            {"previous_pid": job["runner_pid"], "state": "paused"})
                recovered += 1
        return recovered

    @staticmethod
    def _pid_is_alive(pid: int | None) -> bool:
        if pid is None:
            return False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        return True

    @staticmethod
    def _task_log(connection: sqlite3.Connection, task_id: str,
                  level: str, message: str) -> None:
        connection.execute("INSERT INTO task_logs(log_id,task_id,timestamp,level,message) VALUES(?,?,?,?,?)",
                           (str(uuid4()), task_id, utc_now(), level, message))

    @staticmethod
    def _event(connection: sqlite3.Connection, job_id: str, event: str,
                details: dict) -> None:
        connection.execute("INSERT INTO job_events(event_id,job_id,timestamp,event,details_json) "
                           "VALUES(?,?,?,?,?)",
                           (str(uuid4()), job_id, utc_now(), event,
                            json.dumps(details, sort_keys=True)))


class JobEngine:
    """Sequential local task runner. Built-in tasks never perform network or tool actions."""

    def __init__(self, settings: Settings, registry: ProgramRegistry | None = None,
                 snapshots: ScopeSnapshots | None = None,
                 database: StateDatabase | None = None,
                 handlers: dict[str, TaskHandler] | None = None) -> None:
        self.settings = settings
        self.database = database or StateDatabase(settings.database_path)
        self.registry = registry or ProgramRegistry(settings, self.database)
        self.snapshots = snapshots or self.registry.snapshots
        self.store = JobStore(self.database)
        self.handlers: dict[str, TaskHandler] = {
            "scope_checkpoint": self._scope_checkpoint,
            "offline_assessment_plan": self._offline_assessment_plan,
        }
        if handlers:
            self.handlers.update(handlers)

    def create(self, program_id: str, snapshot_id: str, snapshot_hash: str,
               tasks: list[TaskDefinition] | None = None) -> dict:
        binding = self.registry.current_binding(program_id, snapshot_id, snapshot_hash)
        view = self.snapshots.show(binding["policy_id"], snapshot_id)
        if view["snapshot_sha256"] != snapshot_hash or view["scope_approval_state"] != "approved":
            raise SafetyError("An exact, fully approved scope snapshot is required for job creation")
        definitions = tasks or [
            TaskDefinition("scope_checkpoint", "scope_checkpoint"),
            TaskDefinition("offline_plan", "offline_assessment_plan", ("scope_checkpoint",)),
        ]
        unknown = {task.task_type for task in definitions} - set(self.handlers)
        if unknown:
            raise ValidationError(f"Unknown task type(s): {sorted(unknown)}")
        return self.store.create(binding, definitions)

    def start(self, job_id: str) -> dict:
        return self._execute(job_id, allowed_states={"pending"})

    def resume(self, job_id: str) -> dict:
        return self._execute(job_id, allowed_states={"paused", "awaiting_approval"})

    def _execute(self, job_id: str, allowed_states: set[str]) -> dict:
        job = self.store.get(job_id)
        if job["state"] not in allowed_states:
            raise ValidationError(f"Job in state {job['state']} cannot be started or resumed")
        try:
            binding = self.registry.current_binding(job["program_id"], job["snapshot_id"],
                                                    job["snapshot_hash"])
            if binding["policy_id"] != job["policy_id"]:
                raise SafetyError("Job policy binding is no longer current")
            view = self.snapshots.show(job["policy_id"], job["snapshot_id"])
            if (view["snapshot_sha256"] != job["snapshot_hash"]
                    or view["scope_approval_state"] != "approved"):
                raise SafetyError("Job scope approval is missing, revoked, or mismatched")
        except (SafetyError, ValidationError) as exc:
            if job["state"] != "awaiting_approval":
                self.store.transition(job_id, "awaiting_approval", error=str(exc))
            return self.store.get(job_id)
        self.store.transition(job_id, "running", runner_pid=os.getpid())
        while True:
            job = self.store.get(job_id)
            if job["state"] != "running":
                return job
            task = self.store.claim_next_task(job_id)
            if task is None:
                finalized = self.store.finalize(job_id)
                if finalized is not None and finalized["state"] != "running":
                    return finalized
                return self.store.get(job_id)
            context = self._context(job)
            try:
                result = self.handlers[task["task_type"]](context)
                self.store.complete_task(task["task_id"], result)
            except Exception as exc:
                self.store.fail_task(task, f"{type(exc).__name__}: {exc}")

    def pause(self, job_id: str) -> dict:
        return self.store.transition(job_id, "paused")

    def cancel(self, job_id: str) -> dict:
        return self.store.transition(job_id, "cancelled")

    def _context(self, job: dict) -> TaskContext:
        snapshot = self.snapshots.load(job["policy_id"], job["snapshot_id"])["snapshot"]
        program = self.registry.show(job["program_id"])
        return TaskContext(job=job, snapshot=snapshot, program=program)

    def _scope_checkpoint(self, context: TaskContext) -> dict[str, Any]:
        return {"snapshot_id": context.snapshot["snapshot_id"],
                "snapshot_hash": context.job["snapshot_hash"],
                "target_count": len(context.snapshot["targets"]),
                "execution": "scope approval verified; no target activity performed"}

    @staticmethod
    def _offline_assessment_plan(context: TaskContext) -> dict[str, Any]:
        manifest = {"program": context.program["name"], "entries": [
            {"type": target["type"], "value": target["value"], "status": "verified"}
            for target in context.snapshot["targets"]
        ]}
        plan = make_plan(manifest)
        plan["execution"] = "offline planning only; no scanners or assessment tools executed"
        plan["scope_snapshot_hash"] = context.job["snapshot_hash"]
        return plan

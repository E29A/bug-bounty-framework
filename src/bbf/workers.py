"""SQLite-backed task workers with expiring leases and idempotency keys."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from bbf.database import StateDatabase
from bbf.errors import SafetyError, ValidationError
from bbf.jobs import JobEngine
from bbf.models import utc_now


def _timestamp_after(seconds: int) -> str:
    return (datetime.now(UTC) + timedelta(seconds=seconds)).isoformat()


class WorkerEngine:
    """Claims persistent job tasks one at a time and renews task leases."""

    def __init__(self, engine: JobEngine, database: StateDatabase | None = None) -> None:
        self.engine = engine
        self.database = database or engine.database

    def start(self, *, lease_seconds: int = 60, poll_seconds: float = 1.0,
              idle_timeout: float | None = None, max_tasks: int | None = None,
              worker_id: str | None = None, job_id: str | None = None) -> dict[str, Any]:
        if not 5 <= lease_seconds <= 3600:
            raise ValidationError("Worker lease must be between 5 and 3600 seconds")
        if poll_seconds < 0.05:
            raise ValidationError("Worker poll interval must be at least 0.05 seconds")
        if idle_timeout is not None and idle_timeout < 0:
            raise ValidationError("Worker idle timeout cannot be negative")
        if max_tasks is not None and max_tasks < 1:
            raise ValidationError("Worker task limit must be positive")
        identifier = worker_id or str(uuid4())
        timestamp = utc_now()
        with self.database.connect() as connection:
            row = connection.execute("SELECT state FROM workers WHERE worker_id=?", (identifier,)).fetchone()
            if row and row["state"] in {"running", "stopping"}:
                raise SafetyError(f"Worker {identifier} is already {row['state']}")
            connection.execute(
                "INSERT INTO workers(worker_id,state,started_at,heartbeat_at,stopped_at) "
                "VALUES(?,'running',?,?,NULL) ON CONFLICT(worker_id) DO UPDATE SET "
                "state='running',started_at=excluded.started_at,heartbeat_at=excluded.heartbeat_at,"
                "stopped_at=NULL,current_lease_key=NULL,error=NULL",
                (identifier, timestamp, timestamp),
            )

        completed = 0
        idle_since = time.monotonic()
        try:
            while True:
                state = self._worker_state(identifier)
                if state in {"stopping", "stopped"}:
                    break
                self._heartbeat(identifier)
                claim = self.claim(identifier, lease_seconds, job_id=job_id)
                if claim is None:
                    self._finalize_jobs()
                    if idle_timeout is not None and time.monotonic() - idle_since >= idle_timeout:
                        break
                    time.sleep(poll_seconds)
                    continue
                idle_since = time.monotonic()
                self._execute_claim(identifier, claim, lease_seconds)
                completed += 1
                if max_tasks is not None and completed >= max_tasks:
                    break
        except KeyboardInterrupt:
            with self.database.connect() as connection:
                connection.execute("UPDATE workers SET state='stopping' WHERE worker_id=?",
                                   (identifier,))
        finally:
            self._finish_worker(identifier)
        return self.status(identifier)

    def claim(self, worker_id: str, lease_seconds: int = 60,
              job_id: str | None = None) -> dict[str, Any] | None:
        if not 5 <= lease_seconds <= 3600:
            raise ValidationError("Worker lease must be between 5 and 3600 seconds")
        now = utc_now()
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            expired = connection.execute(
                "SELECT * FROM worker_task_leases WHERE lease_state='leased' AND lease_until<=?",
                (now,),
            ).fetchall()
            for lease in expired:
                connection.execute(
                    "UPDATE worker_task_leases SET lease_state='released',last_error=? "
                    "WHERE idempotency_key=? AND lease_state='leased'",
                    ("Lease expired; task is recoverable", lease["idempotency_key"]),
                )
                connection.execute(
                    "UPDATE job_tasks SET state='pending' WHERE task_id=? AND state='running'",
                    (lease["task_id"],),
                )
                connection.execute(
                    "UPDATE workers SET state='stopped',stopped_at=?,current_lease_key=NULL "
                    "WHERE worker_id=? AND current_lease_key=? AND state IN ('running','stopping')",
                    (now, lease["worker_id"], lease["idempotency_key"]),
                )
                self._task_log(connection, lease["task_id"], "WARNING",
                               "Worker lease expired; task returned to pending")

            worker = connection.execute("SELECT state FROM workers WHERE worker_id=?",
                                         (worker_id,)).fetchone()
            if worker is None or worker["state"] != "running":
                raise SafetyError("Worker must be registered and running before claiming tasks")
            if job_id is None:
                jobs = connection.execute(
                    "SELECT * FROM jobs WHERE state IN ('pending','running') OR "
                    "(state='paused' AND error LIKE 'Interrupted runner recovered%') "
                    "ORDER BY created_at,job_id").fetchall()
            else:
                jobs = connection.execute(
                    "SELECT * FROM jobs WHERE job_id=? AND (state IN ('pending','running') OR "
                    "(state='paused' AND error LIKE 'Interrupted runner recovered%'))", (job_id,)).fetchall()
            for job in jobs:
                tasks = connection.execute(
                    "SELECT * FROM job_tasks WHERE job_id=? ORDER BY ordinal", (job["job_id"],)
                ).fetchall()
                states = {task["name"]: task["state"] for task in tasks}
                for task in tasks:
                    if task["state"] != "pending":
                        continue
                    dependencies = json.loads(task["dependencies_json"])
                    dependency_states = [states[name] for name in dependencies]
                    if any(state in {"failed", "skipped"} for state in dependency_states):
                        connection.execute(
                            "UPDATE job_tasks SET state='skipped',error=? WHERE task_id=?",
                            ("A dependency did not complete", task["task_id"]),
                        )
                        self._task_log(connection, task["task_id"], "WARNING",
                                       "Skipped: dependency failed")
                        states[task["name"]] = "skipped"
                        continue
                    if not all(state == "completed" for state in dependency_states):
                        continue
                    key = f"{job['job_id']}:{task['name']}"
                    previous = connection.execute(
                        "SELECT * FROM worker_task_leases WHERE idempotency_key=?", (key,)
                    ).fetchone()
                    if previous and previous["lease_state"] == "completed":
                        connection.execute("UPDATE job_tasks SET state='completed' WHERE task_id=?",
                                           (task["task_id"],))
                        states[task["name"]] = "completed"
                        continue
                    if previous and previous["lease_state"] == "leased":
                        continue
                    expiration = _timestamp_after(lease_seconds)
                    if previous:
                        connection.execute(
                            "UPDATE worker_task_leases SET worker_id=?,lease_state='leased',"
                            "lease_until=?,renewed_at=?,last_error=NULL WHERE idempotency_key=?",
                            (worker_id, expiration, now, key),
                        )
                    else:
                        connection.execute(
                            "INSERT INTO worker_task_leases(idempotency_key,job_id,task_id,worker_id,"
                            "lease_state,lease_until,created_at,renewed_at) VALUES(?,?,?,?,?,?,?,?)",
                            (key, job["job_id"], task["task_id"], worker_id, "leased",
                             expiration, now, now),
                        )
                    if job["state"] == "pending":
                        connection.execute(
                            "UPDATE jobs SET state='running',updated_at=? WHERE job_id=? AND state='pending'",
                            (now, job["job_id"]),
                        )
                        self._event(connection, job["job_id"], "state_changed",
                                    {"from": "pending", "to": "running", "worker_id": worker_id})
                    elif job["state"] == "paused":
                        connection.execute("UPDATE jobs SET state='running',error=NULL,updated_at=? "
                                           "WHERE job_id=? AND state='paused'",
                                           (now, job["job_id"]))
                        self._event(connection, job["job_id"], "state_changed",
                                    {"from": "paused", "to": "running", "worker_id": worker_id})
                    connection.execute("UPDATE job_tasks SET state='running',attempts=attempts+1 "
                                       "WHERE task_id=? AND state='pending'", (task["task_id"],))
                    connection.execute("UPDATE workers SET current_lease_key=? WHERE worker_id=?",
                                       (key, worker_id))
                    self._task_log(connection, task["task_id"], "INFO",
                                   f"Claimed by worker {worker_id}; idempotency key {key}")
                    claimed = connection.execute("SELECT * FROM job_tasks WHERE task_id=?",
                                                 (task["task_id"],)).fetchone()
                    return {"job": dict(job), "task": self.engine.store._decode_task(claimed),
                            "idempotency_key": key, "lease_until": expiration}
        return None

    def renew(self, worker_id: str, idempotency_key: str, lease_seconds: int = 60) -> str:
        if not 5 <= lease_seconds <= 3600:
            raise ValidationError("Worker lease must be between 5 and 3600 seconds")
        expiration = _timestamp_after(lease_seconds)
        with self.database.connect() as connection:
            cursor = connection.execute(
                "UPDATE worker_task_leases SET lease_until=?,renewed_at=? WHERE idempotency_key=? "
                "AND worker_id=? AND lease_state='leased' AND lease_until>?",
                (expiration, utc_now(), idempotency_key, worker_id, utc_now()),
            )
            if cursor.rowcount != 1:
                raise SafetyError("Cannot renew missing, expired, or non-owned worker lease")
            connection.execute("UPDATE workers SET heartbeat_at=? WHERE worker_id=?",
                               (utc_now(), worker_id))
        return expiration

    def release(self, worker_id: str, idempotency_key: str, error: str = "") -> None:
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            lease = connection.execute(
                "SELECT * FROM worker_task_leases WHERE idempotency_key=? AND worker_id=? "
                "AND lease_state='leased'", (idempotency_key, worker_id),
            ).fetchone()
            if lease is None:
                raise SafetyError("Cannot release a lease that is not owned by this worker")
            connection.execute("UPDATE worker_task_leases SET lease_state='released',last_error=?,"
                               "lease_until=? WHERE idempotency_key=?",
                               (error[:1000], utc_now(), idempotency_key))
            connection.execute("UPDATE job_tasks SET state='pending' WHERE task_id=? AND state='running'",
                               (lease["task_id"],))
            connection.execute("UPDATE workers SET current_lease_key=NULL WHERE worker_id=?",
                               (worker_id,))
            self._task_log(connection, lease["task_id"], "WARNING", "Lease released")

    def request_stop(self, worker_id: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            cursor = connection.execute(
                "UPDATE workers SET state='stopping',heartbeat_at=? WHERE worker_id=? "
                "AND state IN ('running','stopping')", (utc_now(), worker_id),
            )
            if cursor.rowcount != 1:
                raise ValidationError(f"Worker {worker_id} is not running")
        return self.status(worker_id)

    def status(self, worker_id: str | None = None) -> Any:
        with self.database.connect() as connection:
            if worker_id:
                row = connection.execute("SELECT * FROM workers WHERE worker_id=?",
                                         (worker_id,)).fetchone()
                if row is None:
                    raise ValidationError(f"Worker {worker_id} does not exist")
                return dict(row)
            return [dict(row) for row in connection.execute(
                "SELECT * FROM workers ORDER BY started_at").fetchall()]

    def recover_expired(self) -> int:
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                "SELECT idempotency_key,task_id FROM worker_task_leases "
                "WHERE lease_state='leased' AND lease_until<=?", (utc_now(),),
            ).fetchall()
            for row in rows:
                connection.execute("UPDATE worker_task_leases SET lease_state='released',last_error=? "
                                   "WHERE idempotency_key=?", ("Lease expired during recovery",
                                                                 row["idempotency_key"]))
                connection.execute("UPDATE job_tasks SET state='pending' WHERE task_id=? AND state='running'",
                                   (row["task_id"],))
                connection.execute(
                    "UPDATE workers SET state='stopped',stopped_at=?,current_lease_key=NULL "
                    "WHERE current_lease_key=? AND state IN ('running','stopping')",
                    (utc_now(), row["idempotency_key"]),
                )
                self._task_log(connection, row["task_id"], "WARNING", "Expired lease recovered")
            return len(rows)

    def _execute_claim(self, worker_id: str, claim: dict[str, Any], lease_seconds: int) -> None:
        job, task, key = claim["job"], claim["task"], claim["idempotency_key"]
        renewal_stop = threading.Event()
        renewal_thread: threading.Thread | None = None
        authorization_error = False
        try:
            try:
                binding = self.engine.registry.current_binding(job["program_id"], job["snapshot_id"],
                                                               job["snapshot_hash"])
                if binding["policy_id"] != job["policy_id"]:
                    raise SafetyError("Worker job policy binding is no longer current")
                view = self.engine.snapshots.show(job["policy_id"], job["snapshot_id"])
                if (view["snapshot_sha256"] != job["snapshot_hash"]
                        or view["scope_approval_state"] != "approved"):
                    raise SafetyError("Worker job scope approval is missing, revoked, or mismatched")
            except (SafetyError, ValidationError):
                authorization_error = True
                raise
            context = self.engine._context(self.engine.store.get(job["job_id"]))
            handler = self.engine.handlers[task["task_type"]]
            self.renew(worker_id, key, lease_seconds)
            renewal_thread = threading.Thread(
                target=self._renew_until_stopped,
                args=(renewal_stop, worker_id, key, lease_seconds), daemon=True,
            )
            renewal_thread.start()
            result = handler(context)
            renewal_stop.set()
            renewal_thread.join(timeout=2)
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                lease = connection.execute(
                    "SELECT * FROM worker_task_leases WHERE idempotency_key=? AND worker_id=? "
                    "AND lease_state='leased' AND lease_until>?",
                    (key, worker_id, utc_now()),
                ).fetchone()
                if lease is None:
                    raise SafetyError("Task lease expired before completion; result was discarded")
                connection.execute("UPDATE job_tasks SET state='completed',result_json=?,error=NULL "
                                   "WHERE task_id=? AND state='running'",
                                   (json.dumps(result, sort_keys=True), task["task_id"]))
                connection.execute("UPDATE worker_task_leases SET lease_state='completed',completed_at=? "
                                   "WHERE idempotency_key=?", (utc_now(), key))
                connection.execute("UPDATE workers SET current_lease_key=NULL WHERE worker_id=?",
                                   (worker_id,))
                self._task_log(connection, task["task_id"], "INFO", "Completed under worker lease")
            self.engine.store.finalize(job["job_id"])
        except KeyboardInterrupt:
            renewal_stop.set()
            if renewal_thread is not None:
                renewal_thread.join(timeout=2)
            try:
                self.release(worker_id, key, "Worker interrupted; task returned to pending")
            except SafetyError:
                pass
            raise
        except Exception as exc:
            renewal_stop.set()
            if renewal_thread is not None:
                renewal_thread.join(timeout=2)
            message = f"{type(exc).__name__}: {exc}"
            try:
                current = self.engine.store.task_status(job["job_id"], task["name"])[0]
                if authorization_error and current["state"] == "running":
                    with self.database.connect() as connection:
                        connection.execute("UPDATE job_tasks SET state='pending' WHERE task_id=?",
                                           (task["task_id"],))
                        self._task_log(connection, task["task_id"], "WARNING",
                                       "Execution held pending renewed approval")
                with self.database.connect() as connection:
                    active_lease = connection.execute(
                        "SELECT 1 FROM worker_task_leases WHERE idempotency_key=? AND worker_id=? "
                        "AND lease_state='leased' AND lease_until>?",
                        (key, worker_id, utc_now()),
                    ).fetchone()
                if active_lease and not authorization_error and current["state"] == "running":
                    self.engine.store.fail_task(current, message)
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE worker_task_leases SET lease_state=?,last_error=?,lease_until=? "
                        "WHERE idempotency_key=? AND worker_id=? AND lease_state='leased'",
                        ("failed" if active_lease else "released", message[:1000], utc_now(),
                         key, worker_id),
                    )
                    connection.execute("UPDATE workers SET current_lease_key=NULL WHERE worker_id=?",
                                       (worker_id,))
                    if not active_lease and current["state"] == "running":
                        connection.execute("UPDATE job_tasks SET state='pending' WHERE task_id=?",
                                           (task["task_id"],))
                if authorization_error:
                    current_job = self.engine.store.get(job["job_id"])
                    if current_job["state"] == "running":
                        self.engine.store.transition(job["job_id"], "awaiting_approval",
                                                     error=message)
                elif active_lease:
                    self.engine.store.finalize(job["job_id"])
            except Exception:
                pass

    def _renew_until_stopped(self, stop: threading.Event, worker_id: str,
                             key: str, lease_seconds: int) -> None:
        interval = max(1.0, lease_seconds / 3)
        while not stop.wait(interval):
            try:
                self.renew(worker_id, key, lease_seconds)
            except (SafetyError, ValidationError):
                return

    def _finalize_jobs(self) -> None:
        with self.database.connect() as connection:
            ids = [row["job_id"] for row in connection.execute(
                "SELECT job_id FROM jobs WHERE state='running'").fetchall()]
        for job_id in ids:
            self.engine.store.finalize(job_id)

    def _heartbeat(self, worker_id: str) -> None:
        with self.database.connect() as connection:
            connection.execute("UPDATE workers SET heartbeat_at=? WHERE worker_id=?",
                               (utc_now(), worker_id))

    def _worker_state(self, worker_id: str) -> str:
        with self.database.connect() as connection:
            row = connection.execute("SELECT state FROM workers WHERE worker_id=?",
                                     (worker_id,)).fetchone()
        return row["state"] if row else "stopped"

    def _finish_worker(self, worker_id: str) -> None:
        with self.database.connect() as connection:
            connection.execute("UPDATE workers SET state='stopped',heartbeat_at=?,stopped_at=?,"
                               "current_lease_key=NULL WHERE worker_id=?",
                               (utc_now(), utc_now(), worker_id))

    @staticmethod
    def _task_log(connection: Any, task_id: str, level: str, message: str) -> None:
        connection.execute("INSERT INTO task_logs(log_id,task_id,timestamp,level,message) "
                           "VALUES(?,?,?,?,?)", (str(uuid4()), task_id, utc_now(), level, message))

    @staticmethod
    def _event(connection: Any, job_id: str, event: str, details: dict[str, Any]) -> None:
        connection.execute("INSERT INTO job_events(event_id,job_id,timestamp,event,details_json) "
                           "VALUES(?,?,?,?,?)", (str(uuid4()), job_id, utc_now(), event,
                                                  json.dumps(details, sort_keys=True)))

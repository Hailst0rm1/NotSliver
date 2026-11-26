"""
Task Manager: Tracks background operations and their state.

Operations are submitted as async coroutines, tracked by UUID,
and their status/logs stored in SQLite for the web UI to poll.
"""

import json
import uuid
import asyncio
import logging
from datetime import datetime, timezone
from typing import Callable, Coroutine, Optional

from .async_bridge import submit_async, get_loop
from .database import get_db, execute_write, get_active_engagement_id

logger = logging.getLogger(__name__)

_running_tasks: dict[str, asyncio.Task] = {}


def create_operation(op_type: str, session_id: Optional[str], parameters: dict) -> str:
    op_id = str(uuid.uuid4())
    engagement_id = get_active_engagement_id()
    execute_write(
        """INSERT INTO operations (id, type, session_id, status, parameters, engagement_id)
           VALUES (?, ?, ?, 'pending', ?, ?)""",
        (op_id, op_type, session_id, json.dumps(parameters), engagement_id),
    )
    return op_id


def submit_operation(
    op_id: str,
    coro_factory: Callable[..., Coroutine],
    session_id: str,
    params: dict,
) -> None:
    async def _wrapped():
        try:
            execute_write(
                "UPDATE operations SET status='running', started_at=? WHERE id=?",
                (datetime.now(timezone.utc).isoformat(), op_id),
            )
            await coro_factory(op_id, session_id, params)
            execute_write(
                "UPDATE operations SET status='completed', completed_at=? WHERE id=?",
                (datetime.now(timezone.utc).isoformat(), op_id),
            )
        except asyncio.CancelledError:
            execute_write(
                "UPDATE operations SET status='cancelled', completed_at=? WHERE id=?",
                (datetime.now(timezone.utc).isoformat(), op_id),
            )
        except Exception as e:
            logger.error(f"Operation {op_id} failed: {e}", exc_info=True)
            execute_write(
                "UPDATE operations SET status='failed', error_message=?, completed_at=? WHERE id=?",
                (str(e), datetime.now(timezone.utc).isoformat(), op_id),
            )

    async def _track():
        task = asyncio.current_task()
        _running_tasks[op_id] = task
        try:
            await _wrapped()
        finally:
            _running_tasks.pop(op_id, None)

    submit_async(_track())


def log_operation(op_id: str, message: str, level: str = "info", action_id: str = None) -> None:
    execute_write(
        "INSERT INTO operation_logs (operation_id, action_id, level, message) VALUES (?, ?, ?, ?)",
        (op_id, action_id, level, message),
    )


def get_operation(op_id: str) -> Optional[dict]:
    db = get_db()
    row = db.execute("SELECT * FROM operations WHERE id=?", (op_id,)).fetchone()
    return dict(row) if row else None


def get_operation_logs(op_id: str, action_id: str = None, after_id: int = 0) -> list[dict]:
    db = get_db()
    if action_id:
        rows = db.execute(
            "SELECT * FROM operation_logs WHERE operation_id=? AND action_id=? AND id > ? ORDER BY id ASC",
            (op_id, action_id, after_id),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM operation_logs WHERE operation_id=? AND id > ? ORDER BY id ASC",
            (op_id, after_id),
        ).fetchall()
    return [dict(r) for r in rows]


def get_recent_operations(limit: int = 20) -> list[dict]:
    db = get_db()
    rows = db.execute(
        "SELECT * FROM operations ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def cancel_operation(op_id: str) -> bool:
    task = _running_tasks.get(op_id)
    if task and not task.done():
        loop = get_loop()
        loop.call_soon_threadsafe(task.cancel)
        return True
    # Fallback: if task ref is gone but DB still shows running, force-update
    op = get_operation(op_id)
    if op and op["status"] == "running":
        execute_write(
            "UPDATE operations SET status='cancelled', completed_at=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(), op_id),
        )
        return True
    return False

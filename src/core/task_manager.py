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

from .async_bridge import submit_async
from .database import get_db, execute_write, get_active_engagement_id

logger = logging.getLogger(__name__)

_running_tasks: dict = {}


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

    future = submit_async(_wrapped())
    _running_tasks[op_id] = future


def log_operation(op_id: str, message: str, level: str = "info", action_id: str = None) -> None:
    execute_write(
        "INSERT INTO operation_logs (operation_id, action_id, level, message) VALUES (?, ?, ?, ?)",
        (op_id, action_id, level, message),
    )


def get_operation(op_id: str) -> Optional[dict]:
    db = get_db()
    row = db.execute("SELECT * FROM operations WHERE id=?", (op_id,)).fetchone()
    return dict(row) if row else None


def get_operation_logs(op_id: str, action_id: str = None) -> list[dict]:
    db = get_db()
    if action_id:
        rows = db.execute(
            "SELECT * FROM operation_logs WHERE operation_id=? AND action_id=? ORDER BY timestamp ASC",
            (op_id, action_id),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM operation_logs WHERE operation_id=? ORDER BY timestamp ASC",
            (op_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_recent_operations(limit: int = 20) -> list[dict]:
    db = get_db()
    rows = db.execute(
        "SELECT * FROM operations ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def cancel_operation(op_id: str) -> bool:
    future = _running_tasks.get(op_id)
    if future and not future.done():
        future.cancel()
        return True
    return False

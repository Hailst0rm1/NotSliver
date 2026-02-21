"""
Async Bridge: Runs a persistent asyncio event loop in a background thread.

Flask routes use submit_async(coro) to schedule work on the loop and
submit_async_wait(coro) to block until the result is available.
"""

import asyncio
import threading
import logging
from concurrent.futures import Future
from typing import Any, Coroutine, Optional

logger = logging.getLogger(__name__)

_loop: Optional[asyncio.AbstractEventLoop] = None
_thread: Optional[threading.Thread] = None


def _run_loop(loop: asyncio.AbstractEventLoop) -> None:
    asyncio.set_event_loop(loop)
    loop.run_forever()


def start_async_loop() -> asyncio.AbstractEventLoop:
    global _loop, _thread
    if _loop is not None and _loop.is_running():
        return _loop
    _loop = asyncio.new_event_loop()
    _thread = threading.Thread(target=_run_loop, args=(_loop,), daemon=True)
    _thread.start()
    logger.info("Async event loop started in background thread")
    return _loop


def get_loop() -> asyncio.AbstractEventLoop:
    if _loop is None or not _loop.is_running():
        raise RuntimeError("Async loop not started. Call start_async_loop() first.")
    return _loop


def submit_async(coro: Coroutine) -> Future:
    return asyncio.run_coroutine_threadsafe(coro, get_loop())


def submit_async_wait(coro: Coroutine, timeout: float = 30.0) -> Any:
    future = submit_async(coro)
    return future.result(timeout=timeout)


def stop_async_loop() -> None:
    global _loop, _thread
    if _loop is not None and _loop.is_running():
        _loop.call_soon_threadsafe(_loop.stop)
        if _thread is not None:
            _thread.join(timeout=5.0)
    _loop = None
    _thread = None

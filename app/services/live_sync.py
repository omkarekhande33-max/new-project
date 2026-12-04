"""In-memory live update event bus for zero-polling Server-Sent Events (SSE) push."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any, AsyncIterator

from app.db import utc_now_iso

_LOCK = threading.Lock()
_VERSION = 1
_LAST_EVENT: dict[str, Any] = {
    "version": 1,
    "scope": "init",
    "message": "",
    "target_user_id": None,
    "updated_at": utc_now_iso(),
}
_SUBSCRIBERS: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()


def get_live_state() -> dict[str, Any]:
    with _LOCK:
        return dict(_LAST_EVENT)


def publish_live_update(
    scope: str,
    *,
    message: str = "",
    target_user_id: int | None = None,
) -> int:
    """Advance the live state version and wake all connected SSE clients."""
    global _VERSION, _LAST_EVENT
    with _LOCK:
        _VERSION += 1
        new_version = _VERSION
        payload: dict[str, Any] = {
            "version": new_version,
            "scope": scope,
            "message": message,
            "target_user_id": target_user_id,
            "updated_at": utc_now_iso(),
        }
        _LAST_EVENT = payload
        subs = list(_SUBSCRIBERS)

    for loop, queue in subs:
        try:
            loop.call_soon_threadsafe(_enqueue_latest, queue, payload)
        except RuntimeError:
            pass
    return new_version


def _enqueue_latest(queue: asyncio.Queue[dict[str, Any]], payload: dict[str, Any]) -> None:
    if queue.full():
        try:
            queue.get_nowait()
        except asyncio.QueueEmpty:
            pass
    try:
        queue.put_nowait(payload)
    except asyncio.QueueFull:
        pass


async def subscribe_live_events() -> AsyncIterator[str]:
    """Yield SSE frames on state changes without hitting the database while idle."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=16)
    entry = (loop, queue)
    with _LOCK:
        _SUBSCRIBERS.add(entry)
        initial = dict(_LAST_EVENT)

    try:
        yield f"data: {json.dumps(initial)}\n\n"
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=20.0)
                yield f"data: {json.dumps(event)}\n\n"
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
    except asyncio.CancelledError:
        return
    finally:
        with _LOCK:
            _SUBSCRIBERS.discard(entry)

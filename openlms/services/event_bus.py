"""In-process event bus for pushing alerts to SSE clients.

Thread-safe pub/sub using threading.Condition + deque ring buffer.
Background services call publish(); the SSE endpoint calls subscribe()
which yields events as they arrive.

No external dependencies — stdlib only.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Iterator

_BUFFER_SIZE = 100

_lock = threading.Condition()
_events: deque[dict] = deque(maxlen=_BUFFER_SIZE)
_seq: int = 0


def publish(event_type: str, payload: dict) -> None:
    """Publish an event. Thread-safe. All subscribers are woken up."""
    global _seq
    with _lock:
        _seq += 1
        event = {
            "seq": _seq,
            "type": event_type,
            "ts": time.time(),
            **payload,
        }
        _events.append(event)
        _lock.notify_all()


def subscribe(since: int = 0) -> Iterator[dict]:
    """Yield events as they arrive. Blocks until event or heartbeat.

    The lock is held ONLY during the brief data-collection phase.
    Yields happen outside the lock so client disconnects never
    trigger "cannot release un-acquired lock" errors.

    Args:
        since: sequence number to resume from (for catch-up on reconnect).

    Yields:
        dict events. Yields heartbeat dicts every 30s if no real events.
    """
    last_heartbeat = time.time()

    # Initial catch-up
    with _lock:
        pending = [ev for ev in list(_events) if ev["seq"] > since]
    for ev in pending:
        since = ev["seq"]
        last_heartbeat = time.time()
        yield ev

    # Main loop
    while True:
        with _lock:
            _lock.wait(timeout=30)
            pending = [ev for ev in list(_events) if ev["seq"] > since]
            do_heartbeat = (time.time() - last_heartbeat >= 30)
            if do_heartbeat:
                last_heartbeat = time.time()

        for ev in pending:
            since = ev["seq"]
            last_heartbeat = time.time()
            yield ev

        if do_heartbeat and not pending:
            yield {"type": "heartbeat", "ts": time.time()}


def snapshot_since(since: int = 0) -> list[dict]:
    """Return buffered events newer than ``since`` without blocking.

    Used by the async SSE endpoint so it never parks a worker thread. The
    buffer is bounded (100 events), which is enough for reconnect catch-up.
    """
    with _lock:
        return [ev for ev in list(_events) if ev["seq"] > since]


def current_seq() -> int:
    with _lock:
        return _seq

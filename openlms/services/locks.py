"""Global service locks to prevent VTY exhaustion on network devices.

All services that make Telnet/SSH connections to network devices must acquire
the appropriate lock before running. This prevents multiple services from
concurrently overwhelming switch VTY lines.
"""
from __future__ import annotations

import threading

# Global lock: only one collection service runs at a time
# This prevents poller + topology + tracking + routing from all hitting
# the same switches simultaneously
_global_service_lock = threading.Lock()

# Per-service locks for finer control
_poll_lock = threading.Lock()
_stp_lock = threading.Lock()
_tracking_lock = threading.Lock()
_routing_lock = threading.Lock()
_backup_lock = threading.Lock()
_discovery_lock = threading.Lock()


class ServiceLock:
    """Context manager for service locks with optional timeout."""

    def __init__(self, lock: threading.Lock, timeout: float = 5.0, skip_if_locked: bool = True):
        self.lock = lock
        self.timeout = timeout
        self.skip_if_locked = skip_if_locked
        self.acquired = False

    def __enter__(self):
        self.acquired = self.lock.acquire(blocking=True, timeout=self.timeout)
        if not self.acquired and self.skip_if_locked:
            return self
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.acquired:
            self.lock.release()

    def is_acquired(self) -> bool:
        return self.acquired
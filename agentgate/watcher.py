"""Filesystem watcher with policy enforcement.

Uses watchdog to observe filesystem events. On policy violation in BLOCK mode
the original file content is restored (revert-on-violation). WARN and DRY_RUN
modes log but do not revert.

Limitation (documented): watchdog is post-hoc — the write happens before we
can inspect it. Block mode reverts the write rather than preventing it, which
is sufficient for AI agents that do not race against the watcher.
"""
from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path
from typing import Callable, Dict, Optional

from watchdog.events import (
    FileCreatedEvent,
    FileDeletedEvent,
    FileModifiedEvent,
    FileMovedEvent,
    FileSystemEventHandler,
)
from watchdog.observers import Observer

from .audit import AuditLog
from .policy import PolicyAction, PolicyDecision, PolicyEngine


# ─── Snapshot helpers ─────────────────────────────────────────────────────────


def _snapshot_dir(path: Path, snap_dir: Path) -> None:
    """Recursively copy current state of path into snap_dir (best-effort)."""
    if path.is_dir():
        for item in path.rglob("*"):
            if item.is_file():
                dest = snap_dir / item.relative_to(path.parent)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dest)
    elif path.is_file():
        dest = snap_dir / path.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)


# ─── Event handler ────────────────────────────────────────────────────────────


class PolicyHandler(FileSystemEventHandler):
    """Intercepts filesystem events and enforces policy decisions."""

    def __init__(
        self,
        engine: PolicyEngine,
        audit: AuditLog,
        snap_dir: Path,
        on_violation: Optional[Callable[[str, Path, PolicyDecision], None]] = None,
    ):
        super().__init__()
        self.engine = engine
        self.audit = audit
        self.snap_dir = snap_dir
        self.on_violation = on_violation
        # Cache original content of files before session started (for revert)
        self._originals: Dict[str, Optional[bytes]] = {}
        self._lock = threading.Lock()

    def _cache_original(self, path: Path) -> None:
        key = str(path)
        with self._lock:
            if key not in self._originals:
                if path.exists() and path.is_file():
                    try:
                        self._originals[key] = path.read_bytes()
                    except OSError:
                        self._originals[key] = None
                else:
                    self._originals[key] = None  # didn't exist before

    def _revert(self, path: Path) -> None:
        key = str(path)
        with self._lock:
            original = self._originals.get(key)
        if original is None:
            # File didn't exist before — delete it
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        else:
            try:
                path.write_bytes(original)
            except OSError:
                pass

    def _handle_write(self, path_str: str) -> None:
        path = Path(path_str)
        # Ignore our own snap dir and the .agentgate dir
        if ".agentgate" in path.parts or str(self.snap_dir) in path_str:
            return
        if not path.is_file():
            return

        self._cache_original(path)
        decision = self.engine.check_file_write(path)
        self.audit.log("file_write", str(path), decision)

        if decision.action == PolicyAction.BLOCK:
            self._revert(path)
            if self.on_violation:
                self.on_violation("file_write", path, decision)
        elif decision.action in (PolicyAction.WARN, PolicyAction.DRY_RUN):
            if self.on_violation:
                self.on_violation("file_write", path, decision)

    def _handle_delete(self, path_str: str) -> None:
        path = Path(path_str)
        if ".agentgate" in path.parts:
            return

        self._cache_original(path)
        decision = self.engine.check_file_delete(path)
        self.audit.log("file_delete", str(path), decision)

        if decision.action == PolicyAction.BLOCK:
            self._revert(path)
            if self.on_violation:
                self.on_violation("file_delete", path, decision)
        elif decision.action in (PolicyAction.WARN, PolicyAction.DRY_RUN):
            if self.on_violation:
                self.on_violation("file_delete", path, decision)

    def on_created(self, event: FileCreatedEvent) -> None:
        if not event.is_directory:
            self._handle_write(event.src_path)

    def on_modified(self, event: FileModifiedEvent) -> None:
        if not event.is_directory:
            self._handle_write(event.src_path)

    def on_deleted(self, event: FileDeletedEvent) -> None:
        if not event.is_directory:
            self._handle_delete(event.src_path)

    def on_moved(self, event: FileMovedEvent) -> None:
        if not event.is_directory:
            # Treat as delete src + write dest
            self._handle_delete(event.src_path)
            self._handle_write(event.dest_path)


# ─── Watcher lifecycle ────────────────────────────────────────────────────────


class Watcher:
    def __init__(
        self,
        watch_dir: Path,
        engine: PolicyEngine,
        audit: AuditLog,
        snap_dir: Path,
        on_violation: Optional[Callable] = None,
    ):
        self.watch_dir = watch_dir
        self.handler = PolicyHandler(engine, audit, snap_dir, on_violation)
        self._observer: Optional[Observer] = None

    def start(self) -> None:
        self._observer = Observer()
        self._observer.schedule(self.handler, str(self.watch_dir), recursive=True)
        self._observer.start()

    def stop(self) -> None:
        if self._observer:
            self._observer.stop()
            self._observer.join()

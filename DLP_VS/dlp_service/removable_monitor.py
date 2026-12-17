import ctypes
import json
import os
import time
from pathlib import Path


DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3


class RemovableDriveMonitor:
    def __init__(
        self,
        state_path: str,
        supported_extensions: set[str],
        extra_roots=(),
        stable_seconds: float = 2.0,
        scan_all_external_drives: bool = True,
    ) -> None:
        self.state_path = Path(state_path)
        self.supported_extensions = {ext.lower() for ext in supported_extensions}
        self.extra_roots = tuple(extra_roots)
        self.stable_seconds = stable_seconds
        self.scan_all_external_drives = scan_all_external_drives
        self.system_drive = os.environ.get("SystemDrive", "C:").upper()
        self.workspace_drive = Path.cwd().drive.upper()
        self._state = self._load_state()
        self._pending: dict[str, str] = {}
        self._candidates: dict[str, dict] = {}
        self._known_drives = set(self._iter_logical_drives())

    def iter_changed_files(self):
        for drive in self._iter_target_drives():
            for root, _, files in os.walk(drive):
                for name in files:
                    path = os.path.join(root, name)
                    ext = os.path.splitext(path)[1].lower()
                    if ext not in self.supported_extensions:
                        continue

                    try:
                        stat = os.stat(path)
                    except OSError:
                        continue

                    signature = f"{stat.st_size}:{stat.st_mtime_ns}"
                    if self._state.get(path) == signature:
                        continue

                    if not self._is_stable(path, signature):
                        continue

                    self._pending[path] = signature
                    yield path

        self._save_state()

    def mark_processed(self, path: str) -> None:
        signature = self._pending.pop(path, None)
        if signature is None:
            try:
                stat = os.stat(path)
                signature = f"{stat.st_size}:{stat.st_mtime_ns}"
            except OSError:
                return
        self._state[path] = signature
        self._save_state()

    def mark_failed(self, path: str) -> None:
        self._pending.pop(path, None)
        self._candidates.pop(path, None)

    def _is_stable(self, path: str, signature: str) -> bool:
        now = time.monotonic()
        candidate = self._candidates.get(path)
        if not candidate or candidate.get("signature") != signature:
            self._candidates[path] = {"signature": signature, "first_seen": now}
            return False
        return now - candidate["first_seen"] >= self.stable_seconds

    def _iter_target_drives(self):
        current_drives = set(self._iter_logical_drives())
        new_drives = current_drives - self._known_drives

        for drive in sorted(current_drives):
            drive_type = self._drive_type(drive)
            if (
                drive_type == DRIVE_REMOVABLE
                or drive in new_drives
                or self._is_external_scan_target(drive)
            ):
                yield drive

        for root in self.extra_roots:
            if os.path.exists(root):
                yield root

        self._known_drives = current_drives

    def _iter_logical_drives(self):
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for index in range(26):
            if not bitmask & (1 << index):
                continue
            drive = f"{chr(65 + index)}:\\"
            yield drive

    def _drive_type(self, drive: str) -> int:
        return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive))

    def _is_external_scan_target(self, drive: str) -> bool:
        if not self.scan_all_external_drives:
            return False
        normalized = drive.rstrip("\\").upper()
        if normalized == self.system_drive:
            return False
        if normalized == self.workspace_drive:
            return False
        return self._drive_type(drive) in {DRIVE_FIXED, DRIVE_REMOVABLE}

    def _load_state(self) -> dict[str, str]:
        if not self.state_path.exists():
            return {}
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_state(self) -> None:
        try:
            self.state_path.write_text(
                json.dumps(self._state, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass

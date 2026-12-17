import json
import socket
import tempfile
import time
from pathlib import Path


class BlockStateStore:
    def __init__(self, path: str) -> None:
        self.path = Path(path)

    def block_current_computer(self, source: str, message: str) -> None:
        self.block_computer(socket.gethostname(), source, message)

    def block_computer(self, computer_name: str, source: str, message: str) -> None:
        data = self._read()
        data.setdefault("blocked", {})[computer_name] = {
            "blocked": True,
            "source": source,
            "message": message,
            "timestamp": time.time(),
        }
        self._write(data)

    def unblock_computer(self, computer_name: str) -> None:
        data = self._read()
        blocked = data.setdefault("blocked", {})
        if computer_name in blocked:
            blocked[computer_name]["blocked"] = False
            blocked[computer_name]["unblocked_at"] = time.time()
        self._write(data)

    def get_current_block(self) -> dict | None:
        return self.get_computer_block(socket.gethostname())

    def get_computer_block(self, computer_name: str) -> dict | None:
        data = self._read()
        state = data.get("blocked", {}).get(computer_name)
        if state and state.get("blocked"):
            return state
        return None

    def _read(self) -> dict:
        if not self.path.exists():
            return {"blocked": {}}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"blocked": {}}

    def _write(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8", dir=self.path.parent or ".") as file_obj:
            json.dump(data, file_obj, ensure_ascii=False, indent=2)
            temp_name = file_obj.name
        Path(temp_name).replace(self.path)

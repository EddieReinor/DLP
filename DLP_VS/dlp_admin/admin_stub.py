from dataclasses import dataclass

from dlp_storage import DLPStorage


@dataclass(frozen=True)
class AdminAccess:
    username: str
    password: str


class AdminStubService:
    """Локальный сервис администрирования."""

    def __init__(self, storage: DLPStorage, access: AdminAccess) -> None:
        self.storage = storage
        self.access = access
        self._authenticated = False

    @property
    def is_authenticated(self) -> bool:
        return self._authenticated

    def login(self, username: str, password: str) -> bool:
        self._authenticated = username == self.access.username and password == self.access.password
        return self._authenticated

    def logout(self) -> None:
        self._authenticated = False

    def get_statistics(self, days: int = 7) -> dict:
        self._require_auth()
        return self.storage.get_statistics(days)

    def get_events(self, limit: int = 100) -> list[dict]:
        self._require_auth()
        return self.storage.get_inspections(limit=limit)

    def delete_inspections(self, ids: list[int]) -> int:
        self._require_auth()
        return self.storage.delete_inspections(ids)

    def delete_all_inspections(self) -> int:
        self._require_auth()
        return self.storage.delete_all_inspections()

    def delete_old_records(self, days: int) -> int:
        self._require_auth()
        return self.storage.delete_old_records(days)

    def _require_auth(self) -> None:
        if not self._authenticated:
            raise PermissionError("Admin authentication required")

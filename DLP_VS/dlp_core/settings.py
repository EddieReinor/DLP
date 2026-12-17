import os
from dataclasses import dataclass
from pathlib import Path

#: Папка программы; относительные пути считаются от неё.
BASE_DIR = Path(__file__).resolve().parent.parent

#: Корень проекта.
PROJECT_ROOT = BASE_DIR.parent


def _default(name: str) -> str:
    return str(BASE_DIR / name)


@dataclass(frozen=True)
class AppSettings:
    config_path: str = _default("dlp_config.yaml")
    database_path: str = _default("dlp_inspections.db")
    log_path: str = _default("dlp_events.log")
    webhook_url: str | None = None
    admin_username: str = "admin"
    admin_password: str = "admin"
    client_name: str = "local-client"
    service_poll_seconds: float = 0.02
    usb_poll_seconds: float = 1.0
    usb_stable_seconds: float = 2.0
    usb_state_path: str = _default(".dlp_usb_state.json")
    block_state_path: str = _default(".dlp_block_state.json")
    usb_drive_letters: tuple[str, ...] = ()
    usb_scan_all_external_drives: bool = True
    clipboard_enabled: bool = True
    usb_enabled: bool = True
    clipboard_replace_on_violation: bool = False
    sanitized_dir: str = _default("sanitized")
    gui_state_path: str = _default(".gui_state.json")


def _load_env_file(path: Path) -> None:
    if not path.is_file():
        return

    try:
        content = path.read_text(encoding="utf-8")
    except OSError:
        return

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def _load_env_files() -> None:
    """Ищет .env в папке программы, затем в корне проекта."""
    for candidate in (BASE_DIR / ".env", PROJECT_ROOT / ".env"):
        _load_env_file(candidate)


def _resolve_path(value: str) -> str:
    """Преобразует путь из .env в абсолютный.

    Относительный путь ищется в папке программы, затем в корне проекта.
    """
    path = Path(value).expanduser()
    if path.is_absolute():
        return str(path)

    from_base = BASE_DIR / path
    if from_base.exists():
        return str(from_base)

    from_root = PROJECT_ROOT / path
    if from_root.exists():
        return str(from_root)

    return str(from_base)


def load_settings(env_path: str | None = None) -> AppSettings:
    if env_path:
        _load_env_file(Path(env_path))
    else:
        _load_env_files()

    webhook_url = os.getenv("DLP_WEBHOOK_URL") or None
    return AppSettings(
        config_path=_resolve_path(os.getenv("DLP_CONFIG_PATH", AppSettings.config_path)),
        database_path=_resolve_path(os.getenv("DLP_DATABASE_PATH", AppSettings.database_path)),
        log_path=_resolve_path(os.getenv("DLP_LOG_PATH", AppSettings.log_path)),
        webhook_url=webhook_url,
        admin_username=os.getenv("DLP_ADMIN_USERNAME", AppSettings.admin_username),
        admin_password=os.getenv("DLP_ADMIN_PASSWORD", AppSettings.admin_password),
        client_name=os.getenv("DLP_CLIENT_NAME", AppSettings.client_name),
        service_poll_seconds=_get_float("DLP_SERVICE_POLL_SECONDS", AppSettings.service_poll_seconds),
        usb_poll_seconds=_get_float("DLP_USB_POLL_SECONDS", AppSettings.usb_poll_seconds),
        usb_stable_seconds=_get_float("DLP_USB_STABLE_SECONDS", AppSettings.usb_stable_seconds),
        usb_state_path=_resolve_path(os.getenv("DLP_USB_STATE_PATH", AppSettings.usb_state_path)),
        block_state_path=_resolve_path(os.getenv("DLP_BLOCK_STATE_PATH", AppSettings.block_state_path)),
        usb_drive_letters=_get_drive_letters("DLP_USB_DRIVE_LETTERS"),
        usb_scan_all_external_drives=_get_bool(
            "DLP_USB_SCAN_ALL_EXTERNAL_DRIVES",
            AppSettings.usb_scan_all_external_drives,
        ),
        clipboard_enabled=_get_bool("DLP_CLIPBOARD_ENABLED", AppSettings.clipboard_enabled),
        usb_enabled=_get_bool("DLP_USB_ENABLED", AppSettings.usb_enabled),
        clipboard_replace_on_violation=_get_bool(
            "DLP_CLIPBOARD_REPLACE_ON_VIOLATION",
            AppSettings.clipboard_replace_on_violation,
        ),
        sanitized_dir=_resolve_path(os.getenv("DLP_SANITIZED_DIR", AppSettings.sanitized_dir)),
        gui_state_path=_resolve_path(os.getenv("DLP_GUI_STATE_PATH", AppSettings.gui_state_path)),
    )


def _get_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def _get_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return float(value)
    except ValueError:
        return default


def _get_drive_letters(name: str) -> tuple[str, ...]:
    value = os.getenv(name, "")
    letters = []
    for item in value.split(","):
        letter = item.strip().strip(":\\/")
        if len(letter) == 1 and letter.isalpha():
            letters.append(f"{letter.upper()}:\\")
    return tuple(letters)

import logging
import os
import signal
import time

from dlp_core import AppSettings, FileReader, SimpleDLPEngine, setup_logging
from dlp_service.block_state import BlockStateStore
from dlp_service.block_window import BlockWindowController
from dlp_service.clipboard_monitor import ClipboardMonitor
from dlp_service.removable_monitor import RemovableDriveMonitor
from dlp_storage import DLPStorage


class BackgroundDLPAgent:
    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        setup_logging(settings.log_path)
        self.logger = logging.getLogger("BackgroundDLPAgent")
        self.storage = DLPStorage(settings.database_path)
        self.file_reader = FileReader()
        self.engine = SimpleDLPEngine(
            config_path=settings.config_path,
            webhook_url=settings.webhook_url,
            storage=self.storage,
            file_reader=self.file_reader,
        )
        self.clipboard = ClipboardMonitor(settings.clipboard_replace_on_violation)
        self.usb = RemovableDriveMonitor(
            settings.usb_state_path,
            self.file_reader.supported_extensions,
            settings.usb_drive_letters,
            settings.usb_stable_seconds,
            settings.usb_scan_all_external_drives,
        )
        self.block_state = BlockStateStore(settings.block_state_path)
        self.block_window = BlockWindowController(self.block_state)
        self._running = False
        self._last_usb_scan = 0.0

    def run_forever(self) -> None:
        self._running = True
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        self.logger.info("Background DLP agent started")
        self.block_window.start()

        try:
            while self._running:
                self._reload_policy_config()

                if self.settings.clipboard_enabled:
                    self._check_clipboard()

                now = time.monotonic()
                if self.settings.usb_enabled and now - self._last_usb_scan >= self.settings.usb_poll_seconds:
                    self._check_usb()
                    self._last_usb_scan = now

                time.sleep(self.settings.service_poll_seconds)
        finally:
            self.close()

    def stop(self, signum=None, frame=None) -> None:
        self._running = False

    def close(self) -> None:
        self.block_window.stop()
        self.engine.close()
        self.logger.info("Background DLP agent stopped")

    def _reload_policy_config(self) -> None:
        try:
            if self.engine.reload_config_if_changed():
                self.logger.info("DLP policies updated from %s", self.settings.config_path)
        except Exception as exc:
            self.logger.error("Failed to update DLP policies: %s", exc)

    def _check_clipboard(self) -> None:
        text = self.clipboard.read_text_if_changed()
        if not text:
            return

        source = f"clipboard:{self.settings.client_name}"
        result = self.engine.inspect_text(text, source=source)
        self._apply_clipboard_action(result, source)

    def _check_usb(self) -> None:
        for path in self.usb.iter_changed_files():
            source = f"usb:{path}"
            try:
                text = self.file_reader.extract_text(path)
            except Exception as exc:
                self.logger.error("Failed to read USB file %s: %s", path, exc)
                self.usb.mark_failed(path)
                continue

            result = self.engine.inspect_text(text, source=source, persist=False)
            self.storage.save_inspection(source, result)
            self._apply_usb_action(result, path, source)
            self.usb.mark_processed(path)

    def _apply_clipboard_action(self, result: dict, source: str) -> None:
        if result.get("status") != "VIOLATION":
            return

        policy_action = result.get("policy_decision", {}).get("action", "mask")
        if policy_action == "block":
            self.clipboard.replace_text("")
            self.block_state.block_current_computer(source, self._result_message(result))
            self.logger.warning("Blocked clipboard action for %s", source)
            return

        if policy_action == "mask" and result.get("sanitized_data") is not None:
            self.clipboard.replace_text(result["sanitized_data"])
            self.logger.info("Masked clipboard action for %s", source)

    def _apply_usb_action(self, result: dict, path: str, source: str) -> None:
        if result.get("status") != "VIOLATION":
            return

        policy_action = result.get("policy_decision", {}).get("action", "mask")
        if policy_action == "block":
            self._remove_usb_file(path)
            self.block_state.block_current_computer(source, self._result_message(result))
            return

        if policy_action == "mask":
            self._mask_usb_file(path, result)

    def _remove_usb_file(self, path: str) -> None:
        for _ in range(5):
            try:
                os.remove(path)
                self.logger.warning("Removed USB file: %s", path)
                return
            except FileNotFoundError:
                return
            except PermissionError:
                time.sleep(0.2)
            except OSError as exc:
                self.logger.error("Failed to remove blocked USB file %s: %s", path, exc)
                return

    def _mask_usb_file(self, path: str, result: dict) -> None:
        sanitized = result.get("sanitized_data")
        if sanitized is None:
            return

        ext = os.path.splitext(path)[1].lower()
        target_path = path if ext == ".txt" else os.path.splitext(path)[0] + ".sanitized.txt"
        try:
            with open(target_path, "w", encoding="utf-8") as file_obj:
                file_obj.write(sanitized)
            if target_path != path:
                self._remove_usb_file(path)
            self.logger.info("Masked USB file %s -> %s", path, target_path)
        except OSError as exc:
            self.logger.error("Failed to mask USB file %s: %s", path, exc)

    def _result_message(self, result: dict) -> str:
        violations = result.get("violations", [])
        if not violations:
            return "Обнаружено нарушение политики безопасности."
        types = ", ".join(sorted({item.get("type", "UNKNOWN") for item in violations}))
        first = violations[0].get("snippet", "")
        return f"Найдены конфиденциальные данные: {types}. Фрагмент: {first}"

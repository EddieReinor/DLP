import threading
import tkinter as tk

from dlp_service.block_state import BlockStateStore


class BlockWindowController:
    def __init__(self, state_store: BlockStateStore, poll_ms: int = 1000) -> None:
        self.state_store = state_store
        self.poll_ms = poll_ms
        self._thread: threading.Thread | None = None
        self._root: tk.Tk | None = None
        self._window: tk.Toplevel | None = None
        self._message_var: tk.StringVar | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._root:
            self._root.after(0, self._root.destroy)

    def _run(self) -> None:
        self._root = tk.Tk()
        self._root.withdraw()
        self._poll()
        self._root.mainloop()

    def _poll(self) -> None:
        state = self.state_store.get_current_block()
        if state:
            self._show(state)
        else:
            self._hide()

        if self._root:
            self._root.after(self.poll_ms, self._poll)

    def _show(self, state: dict) -> None:
        message = state.get("message") or "Обнаружено нарушение политики безопасности."
        source = state.get("source") or "unknown"
        text = f"Действие заблокировано\n\n{message}\n\nИсточник: {source}\n\nОжидайте разблокировки администратором."

        if self._window and self._message_var:
            self._message_var.set(text)
            return

        assert self._root is not None
        self._window = tk.Toplevel(self._root)
        self._window.title("DLP: действие заблокировано")
        self._window.attributes("-topmost", True)
        self._window.protocol("WM_DELETE_WINDOW", lambda: None)
        self._window.configure(bg="#1e1e2e")
        self._window.geometry("760x360+120+120")

        self._message_var = tk.StringVar(value=text)
        tk.Label(
            self._window,
            textvariable=self._message_var,
            bg="#1e1e2e",
            fg="#f38ba8",
            font=("Segoe UI", 16, "bold"),
            justify="center",
            wraplength=700,
            padx=32,
            pady=32,
        ).pack(fill="both", expand=True)

    def _hide(self) -> None:
        if self._window:
            self._window.destroy()
            self._window = None
            self._message_var = None

"""Обход файлов при сканировании папок и сохранение обезличенных копий."""

from __future__ import annotations

import os
from typing import Iterable, Sequence

#: Служебные папки, которые пропускаются при обходе.
SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
        "__pycache__",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "site-packages",
        "sanitized",
        "$recycle.bin",
        "system volume information",
    }
)


def _is_skipped_dir(path: str, name: str, excluded: set[str]) -> bool:
    if name.startswith("."):
        return True
    if name.lower() in SKIP_DIR_NAMES:
        return True
    return os.path.normcase(os.path.abspath(path)) in excluded


def collect_files(
    root: str,
    extensions: Iterable[str],
    exclude_paths: Sequence[str] = (),
) -> list[str]:
    """Возвращает отсортированный список подходящих файлов внутри ``root``.

    ``exclude_paths`` — папки, которые не нужно обходить.
    """
    allowed = {extension.lower() for extension in extensions}
    excluded = {os.path.normcase(os.path.abspath(path)) for path in exclude_paths if path}

    found: list[str] = []
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            name
            for name in dirnames
            if not _is_skipped_dir(os.path.join(current, name), name, excluded)
        ]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in allowed:
                found.append(os.path.join(current, name))

    return sorted(found)


def write_sanitized_copy(result: dict, target_path: str) -> str:
    """Сохраняет обезличенный текст результата в файл, возвращает путь."""
    os.makedirs(os.path.dirname(target_path) or ".", exist_ok=True)
    with open(target_path, "w", encoding="utf-8") as file_obj:
        file_obj.write(result.get("sanitized_data", ""))
    return target_path


def sanitized_path_for(source_path: str, file_stem: str | None = None) -> str:
    """Путь для обезличенной копии рядом с исходным файлом."""
    directory = os.path.dirname(source_path)
    stem = file_stem if file_stem is not None else os.path.splitext(os.path.basename(source_path))[0]
    return os.path.join(directory, f"{stem}_sanitized.txt")

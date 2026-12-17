"""Распознавание текста с изображений (OCR).

Поддерживаются Windows OCR (winsdk) и Tesseract (pytesseract). Движок
выбирается автоматически или задаётся в секции ``ocr`` конфигурации.
"""

from __future__ import annotations

import asyncio
import io
import logging
import os
import re
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .settings import BASE_DIR

LOGGER = logging.getLogger("OcrReader")

#: Расширения файлов, которые распознаются как изображения.
IMAGE_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".jpe",
        ".jfif",
        ".bmp",
        ".dib",
        ".gif",
        ".tif",
        ".tiff",
        ".webp",
    }
)

#: Порядок движков по умолчанию при ``engine: auto``.
DEFAULT_ENGINE_ORDER = ("windows", "tesseract")

#: Типовые места установки Tesseract в Windows.
_TESSERACT_HINTS = (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe",
    r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe"),
    os.path.expandvars(r"%LOCALAPPDATA%\Tesseract-OCR\tesseract.exe"),
    os.path.expandvars(r"%PROGRAMFILES%\Tesseract-OCR\tesseract.exe"),
)

#: Соответствие кодов языков префиксам языковых пакетов Tesseract.
_TESSERACT_LANG_ALIASES = {
    "ru": "rus",
    "en": "eng",
    "de": "deu",
    "fr": "fra",
    "es": "spa",
    "it": "ita",
    "uk": "ukr",
    "kk": "kaz",
}


class OcrError(RuntimeError):
    """Ошибка распознавания текста."""


class OcrUnavailableError(OcrError):
    """Ни один OCR-движок недоступен."""


@dataclass(frozen=True)
class OcrConfig:
    """Настройки OCR (секция ``ocr`` в dlp_config.yaml)."""

    enabled: bool = True
    engine: str = "auto"
    languages: tuple[str, ...] = ("ru", "en")
    tesseract_cmd: Optional[str] = None
    preprocess: bool = True
    max_image_side: int = 4200
    upscale_below: int = 1200
    pdf_ocr: bool = True
    pdf_max_pages: int = 30
    max_frames: int = 5
    multi_pass: bool = True
    max_variants: int = 3
    upscale_target: int = 2200
    language_retry: bool = True
    save_steps: bool = True
    steps_dir: str = "ocr_preprocess"
    empty_text_message: str = "На изображении не найден текст"

    @classmethod
    def from_dict(cls, data: dict | None) -> "OcrConfig":
        data = data or {}
        if not isinstance(data, dict):
            LOGGER.warning("Секция ocr в конфиге должна быть словарём, получено: %r", type(data))
            return cls()

        languages = data.get("languages", cls.languages)
        if isinstance(languages, str):
            languages = [part.strip() for part in languages.replace(",", " ").split() if part.strip()]
        languages = tuple(str(item).lower() for item in (languages or cls.languages))

        def _int(name: str, default: int) -> int:
            try:
                return int(data.get(name, default))
            except (TypeError, ValueError):
                LOGGER.warning("Некорректное значение ocr.%s=%r, используется %s", name, data.get(name), default)
                return default

        def _bool(name: str, default: bool) -> bool:
            value = data.get(name, default)
            if isinstance(value, bool):
                return value
            if value is None:
                return default
            return str(value).strip().lower() in {"1", "true", "yes", "y", "on", "да"}

        engine = str(data.get("engine", cls.engine) or "auto").strip().lower()
        if engine in {"", "none", "off"}:
            engine = "auto"

        tesseract_cmd = data.get("tesseract_cmd")
        if tesseract_cmd is not None:
            tesseract_cmd = str(tesseract_cmd).strip() or None

        steps_dir = data.get("steps_dir", cls.steps_dir)
        steps_dir = str(steps_dir).strip() if steps_dir is not None else cls.steps_dir
        if not steps_dir:
            steps_dir = cls.steps_dir

        return cls(
            enabled=_bool("enabled", cls.enabled),
            engine=engine,
            languages=languages,
            tesseract_cmd=tesseract_cmd,
            preprocess=_bool("preprocess", cls.preprocess),
            max_image_side=max(320, _int("max_image_side", cls.max_image_side)),
            upscale_below=max(0, _int("upscale_below", cls.upscale_below)),
            pdf_ocr=_bool("pdf_ocr", cls.pdf_ocr),
            pdf_max_pages=max(1, _int("pdf_max_pages", cls.pdf_max_pages)),
            max_frames=max(1, _int("max_frames", cls.max_frames)),
            multi_pass=_bool("multi_pass", cls.multi_pass),
            max_variants=max(1, _int("max_variants", cls.max_variants)),
            upscale_target=max(0, _int("upscale_target", cls.upscale_target)),
            language_retry=_bool("language_retry", cls.language_retry),
            save_steps=_bool("save_steps", cls.save_steps),
            steps_dir=steps_dir,
        )


@dataclass
class OcrResult:
    """Результат распознавания одного файла."""

    text: str
    engine: str = ""
    images: int = 0
    duration_ms: int = 0
    warnings: list[str] = field(default_factory=list)

    def as_info(self) -> dict:
        info = {
            "method": "ocr",
            "engine": self.engine,
            "images": self.images,
            "ocr_ms": self.duration_ms,
        }
        if self.warnings:
            info["warnings"] = list(self.warnings)
        return info


def _run_coroutine(coro):
    """Выполняет корутину, даже если в текущем потоке уже есть event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    box: dict = {}

    def runner() -> None:
        try:
            box["value"] = asyncio.run(coro)
        except BaseException as exc:  # noqa: BLE001 - пробрасываем в вызывающий поток
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join()
    if "error" in box:
        raise box["error"]
    return box.get("value")


class _WindowsOcrBackend:
    """Встроенный в Windows OCR (Windows.Media.Ocr)."""

    name = "windows"
    title = "Windows OCR"

    def __init__(self, languages: tuple[str, ...]) -> None:
        self.languages = languages
        self._engine = None
        self._engine_language: Optional[str] = None
        self._engines: dict[str, object] = {}

    @property
    def primary_language(self) -> Optional[str]:
        """Язык, которым распознаётся по умолчанию."""
        self._pick_engine()
        return self._engine_language

    # ── доступность ────────────────────────────────────────────────────
    def available(self) -> bool:
        try:
            from winsdk.windows.media.ocr import OcrEngine  # noqa: F401
        except Exception as exc:  # noqa: BLE001 - отсутствие пакета/платформы
            LOGGER.debug("Windows OCR недоступен: %s", exc)
            return False

        try:
            return self._pick_engine() is not None
        except Exception as exc:  # noqa: BLE001
            LOGGER.debug("Не удалось инициализировать Windows OCR: %s", exc)
            return False

    def _pick_engine(self, language: Optional[str] = None):
        from winsdk.windows.globalization import Language
        from winsdk.windows.media.ocr import OcrEngine

        if language:
            cached = self._engines.get(language)
            if cached is not None:
                return cached
            try:
                engine = OcrEngine.try_create_from_language(Language(language))
            except Exception as exc:  # noqa: BLE001
                LOGGER.debug("Язык OCR %s не поддержан: %s", language, exc)
                return None
            if engine is not None:
                self._engines[language] = engine
            return engine

        if self._engine is not None:
            return self._engine

        for tag in self.languages:
            engine = self._pick_engine(tag)
            if engine is not None:
                self._engine = engine
                self._engine_language = tag
                LOGGER.debug("Windows OCR использует язык %s", tag)
                return engine

        engine = OcrEngine.try_create_from_user_profile_languages()
        if engine is not None:
            self._engine = engine
            self._engine_language = "user-profile"
        return engine

    # ── распознавание ──────────────────────────────────────────────────
    def recognize(self, image, language: Optional[str] = None) -> str:
        payload = _encode_image(image)
        text = _run_coroutine(self._recognize_async(payload, language))
        return text

    async def _recognize_async(self, payload: bytes, language: Optional[str] = None) -> str:
        from winsdk.windows.graphics.imaging import BitmapDecoder
        from winsdk.windows.storage.streams import DataWriter, InMemoryRandomAccessStream

        stream = InMemoryRandomAccessStream()
        writer = DataWriter(stream)
        try:
            writer.write_bytes(payload)
            await writer.store_async()
            await writer.flush_async()
        finally:
            writer.detach_stream()

        stream.seek(0)
        decoder = await BitmapDecoder.create_async(stream)
        bitmap = await decoder.get_software_bitmap_async()

        engine = self._pick_engine(language)
        if engine is None:
            raise OcrUnavailableError(
                f"Windows OCR не поддерживает язык {language or self.languages}"
            )

        result = await engine.recognize_async(bitmap)
        return "\n".join(line.text for line in result.lines)


class _TesseractOcrBackend:
    """Внешний Tesseract через pytesseract."""

    name = "tesseract"
    title = "Tesseract OCR"

    def __init__(self, languages: tuple[str, ...], cmd_path: Optional[str] = None) -> None:
        self.languages = languages
        self.cmd_path = cmd_path
        self._resolved_cmd: Optional[str] = None
        self._checked = False

    def _resolve_cmd(self) -> Optional[str]:
        if self._resolved_cmd:
            return self._resolved_cmd

        candidates = []
        if self.cmd_path:
            candidates.append(self.cmd_path)
        found = shutil.which("tesseract")
        if found:
            candidates.append(found)
        candidates.extend(_TESSERACT_HINTS)

        for candidate in candidates:
            if candidate and os.path.isfile(candidate):
                self._resolved_cmd = candidate
                return candidate
        return None

    def available(self) -> bool:
        if self._checked:
            return self._resolved_cmd is not None
        self._checked = True

        try:
            import pytesseract
        except Exception as exc:  # noqa: BLE001
            LOGGER.debug("pytesseract недоступен: %s", exc)
            return False

        cmd = self._resolve_cmd()
        if cmd is None:
            LOGGER.debug("Tesseract не найден в системе")
            return False

        pytesseract.pytesseract.tesseract_cmd = cmd
        try:
            pytesseract.get_tesseract_version()
        except Exception as exc:  # noqa: BLE001
            LOGGER.debug("Tesseract не запускается (%s): %s", cmd, exc)
            self._resolved_cmd = None
            return False
        return True

    def _lang_string(self) -> str:
        aliases = [_TESSERACT_LANG_ALIASES.get(code, code) for code in self.languages]
        return "+".join(aliases) if aliases else "eng"

    def recognize(self, image, language: Optional[str] = None) -> str:
        import pytesseract

        cmd = self._resolve_cmd()
        if cmd:
            pytesseract.pytesseract.tesseract_cmd = cmd
        try:
            return pytesseract.image_to_string(image, lang=self._lang_string())
        except Exception as exc:  # noqa: BLE001
            raise OcrError(f"Tesseract не смог распознать текст: {exc}") from exc


def _encode_image(image) -> bytes:
    """Кодирует PIL-изображение в PNG для передачи в Windows OCR."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _text_score(text: str) -> float:
    """Оценка качества распознанного текста: буквы/цифры и «настоящие» слова."""
    if not text:
        return 0.0
    alnum = sum(1 for char in text if char.isalnum())
    words = sum(
        1
        for token in text.split()
        if sum(1 for char in token if char.isalnum()) >= 3
    )
    return alnum + 2.0 * words


def _is_mostly_latin(text: str) -> bool:
    """Текст в основном латинский — значит, есть смысл позвать английский движок."""
    latin = sum(1 for char in text if "A" <= char <= "Z" or "a" <= char <= "z")
    cyrillic = sum(1 for char in text if "А" <= char <= "я" or char in "Ёё")
    return latin > 5 and latin > cyrillic * 2


def _binarize(image):
    """Ч/б вариант изображения (метод Оцу). Помогает на серых фото с просветом."""
    try:
        import numpy as np
    except Exception as exc:  # noqa: BLE001 - numpy нужен только для этого варианта
        LOGGER.debug("Бинаризация недоступна: %s", exc)
        return None

    gray = image.convert("L")
    array = np.asarray(gray, dtype=np.uint8)
    histogram = np.bincount(array.ravel(), minlength=256).astype(np.float64)
    total = array.size
    sum_all = float((np.arange(256) * histogram).sum())

    weight_background = 0.0
    sum_background = 0.0
    best_threshold, best_variance = 127, -1.0
    for threshold in range(256):
        weight_background += histogram[threshold]
        if weight_background == 0:
            continue
        weight_foreground = total - weight_background
        if weight_foreground == 0:
            break
        sum_background += threshold * histogram[threshold]
        mean_background = sum_background / weight_background
        mean_foreground = (sum_all - sum_background) / weight_foreground
        variance = (
            weight_background
            * weight_foreground
            * (mean_background - mean_foreground) ** 2
        )
        if variance > best_variance:
            best_variance, best_threshold = variance, threshold

    return gray.point(lambda value: 255 if value > best_threshold else 0)


def _safe_name(value: str, limit: int = 80) -> str:
    """Безопасное имя папки/файла для Windows (без запрещённых символов)."""
    value = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(value).strip())
    value = value.rstrip(" .")
    if not value or value in {".", ".."}:
        value = "image"
    return value[:limit].rstrip(" .") or "image"


class _StepSaver:
    """Сохраняет промежуточные изображения предобработки в отдельную папку."""

    def __init__(self, root: Optional[str], source: str, page: int) -> None:
        self.source = source
        self.page = page
        self.directory: Optional[Path] = None
        self.entries: list[str] = []
        self.counter = 0
        if not root:
            return

        directory = Path(root) / _safe_name(source) / f"page_{page:02d}"
        try:
            directory.mkdir(parents=True, exist_ok=True)
            # Удаляем результаты прошлого запуска для этого файла.
            for old in directory.iterdir():
                if old.is_file() and old.suffix.lower() in {".png", ".txt"}:
                    old.unlink()
            self.directory = directory
        except OSError as exc:
            LOGGER.warning("Не удалось подготовить папку этапов OCR %s: %s", directory, exc)

    def save(self, image, name: str, description: str = "") -> None:
        """Сохраняет один этап обработки в PNG с порядковым номером."""
        if self.directory is None:
            return
        self.counter += 1
        filename = f"{self.counter:02d}_{_safe_name(name, 60)}.png"
        try:
            image.save(self.directory / filename, format="PNG")
        except Exception as exc:  # noqa: BLE001 - отладочное сохранение не должно ломать OCR
            self.counter -= 1
            LOGGER.debug("Не удалось сохранить этап %s: %s", name, exc)
            return
        width, height = image.size
        self.entries.append(
            f"{filename} — {description or name} "
            f"({width}x{height}, режим {image.mode})"
        )

    def finish(self, chosen_variant: Optional[str] = None, engine: str = "") -> None:
        """Записывает рядом с картинками краткое описание этапов."""
        if self.directory is None:
            return
        lines = [
            f"Источник: {self.source}",
            f"Страница: {self.page}",
            f"Движок OCR: {engine or '—'}",
        ]
        if chosen_variant:
            lines.append(f"Выбранный вариант распознавания: {chosen_variant}")
        lines.append("")
        lines.append("Этапы предобработки (в порядке выполнения):")
        if self.entries:
            lines.extend(f"  {entry}" for entry in self.entries)
        else:
            lines.append("  (изображения не сохранялись)")
        try:
            (self.directory / "preprocessing.txt").write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            LOGGER.debug("Не удалось записать описание этапов OCR: %s", exc)


class OcrReader:
    """Фасад над OCR-движками: выбор движка, препроцессинг, извлечение текста."""

    def __init__(self, config: Optional[OcrConfig] = None) -> None:
        self.config = config or OcrConfig()
        self.logger = LOGGER
        self._backends: dict[str, object] = {}
        self._available_cache: Optional[list[str]] = None

    # ── создание ───────────────────────────────────────────────────────
    @classmethod
    def from_config(cls, data: dict | None) -> "OcrReader":
        return cls(OcrConfig.from_dict(data))

    # ── свойства ───────────────────────────────────────────────────────
    @property
    def enabled(self) -> bool:
        return bool(self.config.enabled)

    def _candidate_backends(self) -> list[object]:
        order: list[str]
        if self.config.engine in DEFAULT_ENGINE_ORDER:
            order = [self.config.engine] + [name for name in DEFAULT_ENGINE_ORDER if name != self.config.engine]
        elif self.config.engine == "auto":
            order = list(DEFAULT_ENGINE_ORDER)
        else:
            self.logger.warning("Неизвестный OCR-движок %r, используется auto", self.config.engine)
            order = list(DEFAULT_ENGINE_ORDER)

        backends = []
        for name in order:
            backend = self._backends.get(name)
            if backend is None:
                if name == "windows":
                    backend = _WindowsOcrBackend(self.config.languages)
                elif name == "tesseract":
                    backend = _TesseractOcrBackend(self.config.languages, self.config.tesseract_cmd)
                else:  # pragma: no cover - защита от опечаток в конфиге
                    continue
                self._backends[name] = backend
            backends.append(backend)
        return backends

    def available_engines(self) -> list[str]:
        """Имена движков, которые реально работают в этой системе."""
        if not self.config.enabled:
            return []
        if self._available_cache is None:
            found = []
            for backend in self._candidate_backends():
                try:
                    if backend.available():
                        found.append(backend.name)
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug("Проверка движка %s не удалась: %s", backend.name, exc)
            self._available_cache = found
        return list(self._available_cache)

    @property
    def available(self) -> bool:
        return bool(self.available_engines())

    @property
    def steps_dir(self) -> Optional[str]:
        """Абсолютный путь к папке с промежуточными изображениями (или None)."""
        if not self.config.save_steps:
            return None
        raw = (self.config.steps_dir or "").strip()
        if not raw:
            return None
        path = Path(os.path.expanduser(raw))
        if not path.is_absolute():
            path = BASE_DIR / path
        return str(path)

    def _active_backend(self):
        engines = self.available_engines()
        if not engines:
            return None
        for backend in self._candidate_backends():
            if backend.name == engines[0]:
                return backend
        return None

    # ── основной API ───────────────────────────────────────────────────
    def extract_text(self, path: str) -> str:
        return self.extract_text_ex(path).text

    def extract_text_ex(self, path: str) -> OcrResult:
        if not os.path.exists(path):
            raise FileNotFoundError(f"File not found: {path}")
        if not os.path.isfile(path):
            raise ValueError(f"Path is not a file: {path}")

        images, warnings = self._load_images(path)
        return self.extract_from_images(images, label=path, warnings=warnings)

    def extract_from_images(
        self,
        images: list,
        label: str = "",
        warnings: Optional[list[str]] = None,
    ) -> OcrResult:
        """Распознаёт уже загруженные PIL-изображения (например, страницы PDF)."""
        backend = self._active_backend()
        if backend is None:
            raise OcrUnavailableError(
                "OCR недоступен: не найден рабочий движок распознавания. "
                "Включите Windows OCR (пакет winsdk) или установите Tesseract."
            )

        started = time.monotonic()
        warnings = list(warnings or [])
        images = list(images)
        if not images:
            raise OcrError("Нет изображений для распознавания")

        chunks: list[str] = []
        source_name = os.path.basename(label) if label else "изображение"
        display_name = source_name
        page_marker = re.search(r"#(\d+)$", source_name)
        label_page = int(page_marker.group(1)) if page_marker else None
        if page_marker:
            source_name = source_name[: page_marker.start()] or "изображение"
        saver_root = self.steps_dir
        for index, image in enumerate(images, 1):
            page_number = (label_page + index - 1) if label_page is not None else index
            saver = _StepSaver(saver_root, source_name, page_number)
            saver.save(image, "original", "исходное изображение (после поворота по EXIF)")
            variant = None
            try:
                text, variant = self._recognize_best(backend, image, saver)
            except OcrError:
                raise
            except Exception as exc:  # noqa: BLE001
                message = f"{display_name}: страница {index} не распознана ({exc})"
                self.logger.warning(message)
                warnings.append(message)
                continue
            finally:
                saver.finish(chosen_variant=variant, engine=backend.name)
            if variant:
                self.logger.debug("%s: выбран вариант обработки %s", display_name, variant)
            text = (text or "").strip()
            if not text:
                continue
            if len(images) > 1:
                chunks.append(f"[Страница {index}]\n{text}")
            else:
                chunks.append(text)

        result_text = "\n\n".join(chunks).strip()
        duration_ms = int((time.monotonic() - started) * 1000)
        if not result_text:
            hint = "; ".join(warnings) if warnings else "текст не обнаружен"
            raise OcrError(f"{self.config.empty_text_message}: {source_name} ({hint})")

        self.logger.info(
            "OCR %s: движок=%s, изображений=%s, символов=%s, %s мс",
            label or source_name,
            backend.name,
            len(images),
            len(result_text),
            duration_ms,
        )
        return OcrResult(
            text=result_text,
            engine=backend.name,
            images=len(images),
            duration_ms=duration_ms,
            warnings=warnings,
        )

    # ── несколько попыток распознавания ────────────────────────────────

    def _recognize_best(self, backend, image, saver: Optional[_StepSaver] = None) -> tuple[str, str]:
        """Пробует несколько вариантов обработки и возвращает лучший текст."""
        variants = self._build_variants(image, saver=saver)
        best_text, best_score, best_name, best_image = "", -1.0, "", None

        for name, candidate in variants[: self.config.max_variants]:
            try:
                text = backend.recognize(candidate)
            except OcrError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("Вариант %s не сработал: %s", name, exc)
                continue

            score = _text_score(text)
            if score > best_score:
                best_text, best_score, best_name, best_image = text, score, name, candidate

        # Для латинского текста пробуем английский движок.
        if (
            self.config.language_retry
            and backend.name == "windows"
            and best_image is not None
            and _is_mostly_latin(best_text)
        ):
            other_languages = [
                tag for tag in getattr(backend, "languages", ())
                if tag != getattr(backend, "primary_language", None)
            ]
            for language in other_languages[:1]:
                try:
                    alternative = backend.recognize(best_image, language=language)
                except Exception as exc:  # noqa: BLE001
                    self.logger.debug("Язык %s не сработал: %s", language, exc)
                    continue
                if _text_score(alternative) > best_score:
                    best_text, best_score = alternative, _text_score(alternative)
                    best_name = f"{best_name}+{language}"

        return best_text, best_name

    def _build_variants(self, image, saver: Optional[_StepSaver] = None) -> list[tuple[str, object]]:
        """Варианты предобработки: обычный, ч/б и увеличенный."""
        limit = max(1, self.config.max_variants)
        base = self._prepare_image(image, saver=saver, prefix="base")
        variants: list[tuple[str, object]] = [("base", base)]
        if not self.config.multi_pass or len(variants) >= limit:
            return variants

        binarised = _binarize(base)
        if binarised is not None:
            if saver is not None:
                saver.save(binarised, "binarize_otsu", "чёрно-белый вариант (метод Оцу)")
            variants.append(("binarize", binarised))
        if len(variants) >= limit:
            return variants

        width, height = image.size
        longest = max(width, height)
        target = self.config.upscale_target
        if longest and target and longest < target:
            factor = min(2.0, target / float(longest))
            if factor >= 1.3:
                variants.append(
                    (
                        "upscale",
                        self._prepare_image(
                            image, scale=factor, saver=saver, prefix="upscale"
                        ),
                    )
                )

        return variants

    # ── загрузка и подготовка ──────────────────────────────────────────
    def _load_images(self, path: str) -> tuple[list, list[str]]:
        try:
            from PIL import Image, ImageOps, ImageSequence
        except Exception as exc:  # noqa: BLE001
            raise OcrUnavailableError("Не установлен Pillow — без него нельзя прочитать изображение") from exc

        warnings: list[str] = []
        try:
            with Image.open(path) as opened:
                opened.load()
                frames = []
                total = getattr(opened, "n_frames", 1) or 1
                for index, frame in enumerate(ImageSequence.Iterator(opened)):
                    if index >= self.config.max_frames:
                        warnings.append(
                            f"Обработаны первые {self.config.max_frames} страниц из {total}"
                        )
                        break
                    frames.append(ImageOps.exif_transpose(frame.copy()))
        except OcrError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise OcrError(f"Не удалось открыть изображение {os.path.basename(path)}: {exc}") from exc

        if not frames:
            raise OcrError(f"Изображение пустое: {os.path.basename(path)}")
        return frames, warnings

    def _prepare_image(
        self,
        image,
        scale: Optional[float] = None,
        saver: Optional[_StepSaver] = None,
        prefix: str = "",
    ):
        """Приводит изображение к виду, удобному для распознавания."""
        from PIL import Image, ImageOps

        tag = f"{prefix}_" if prefix else ""

        if image.mode in {"RGBA", "LA", "P"}:
            rgba = image.convert("RGBA")
            background = Image.new("RGB", rgba.size, "white")
            background.paste(rgba, mask=rgba.split()[-1])
            image = background
            if saver is not None:
                saver.save(image, f"{tag}color_on_white", "цвет: прозрачность заменена белым фоном")
        elif image.mode not in {"RGB", "L"}:
            image = image.convert("RGB")
            if saver is not None:
                saver.save(image, f"{tag}color_rgb", "цвет: перевод в RGB")

        width, height = image.size
        longest = max(width, height)
        if longest == 0:
            return image

        if scale is not None:
            resize = max(0.1, float(scale))
        elif self.config.upscale_below and longest < self.config.upscale_below:
            resize = min(3.0, self.config.upscale_below / float(longest))
        elif longest > self.config.max_image_side:
            resize = self.config.max_image_side / float(longest)
        else:
            resize = 1.0

        if resize != 1.0:
            new_size = (max(1, int(width * resize)), max(1, int(height * resize)))
            image = image.resize(new_size, Image.LANCZOS)
            if saver is not None:
                saver.save(
                    image,
                    f"{tag}resized_{new_size[0]}x{new_size[1]}",
                    f"масштаб x{resize:.2f} (Lanczos)",
                )

        if self.config.preprocess:
            gray = image.convert("L")
            if saver is not None:
                saver.save(gray, f"{tag}grayscale", "перевод в оттенки серого")
            image = ImageOps.autocontrast(gray, cutoff=1)
            if saver is not None:
                saver.save(image, f"{tag}autocontrast", "автоконтраст (cutoff=1)")

        return image


def ocr_status() -> dict:
    """Короткая сводка о доступности OCR — удобно для диагностики и GUI."""
    reader = OcrReader()
    engines = reader.available_engines()
    return {
        "enabled": reader.enabled,
        "engines": engines,
        "active": engines[0] if engines else None,
        "languages": list(reader.config.languages),
    }

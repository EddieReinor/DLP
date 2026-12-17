import logging
import os
from typing import Optional

import pypdf
from docx import Document

from dlp_core.ocr_reader import (
    IMAGE_EXTENSIONS,
    OcrConfig,
    OcrError,
    OcrReader,
    OcrUnavailableError,
)

#: Расширения, из которых текст извлекается напрямую.
TEXT_EXTENSIONS = frozenset({".txt", ".docx", ".pdf"})


class FileReader:
    """Извлекает текст из файла, а для изображений использует OCR."""

    def __init__(
        self,
        ocr_config: dict | None = None,
        ocr_reader: Optional[OcrReader] = None,
    ) -> None:
        self.logger = logging.getLogger("FileReader")
        self.text_extensions = set(TEXT_EXTENSIONS)
        self._ocr_reader = ocr_reader or OcrReader.from_config(ocr_config)
        self._ocr_enabled = self._ocr_reader.enabled
        self.supported_extensions: set[str] = set()
        self._refresh_supported_extensions()

    # ── настройки OCR ────────────────────────────────────────────────────
    @property
    def ocr_reader(self) -> OcrReader:
        return self._ocr_reader

    @property
    def ocr_enabled(self) -> bool:
        return self._ocr_enabled

    @property
    def image_extensions(self) -> set[str]:
        return set(IMAGE_EXTENSIONS)

    @property
    def ocr_available(self) -> bool:
        return self._ocr_enabled and self._ocr_reader.available

    @property
    def ocr_engine(self) -> str | None:
        engines = self._ocr_reader.available_engines()
        return engines[0] if engines else None

    def set_ocr_enabled(self, enabled: bool) -> None:
        """Включает или выключает OCR на лету."""
        self._ocr_enabled = bool(enabled)
        self._refresh_supported_extensions()

    def configure_ocr(self, ocr_config: dict | None) -> None:
        """Применяет секцию ``ocr`` из dlp_config.yaml."""
        config = OcrConfig.from_dict(ocr_config)
        self._ocr_reader = OcrReader(config)
        self._ocr_enabled = config.enabled
        self._refresh_supported_extensions()

    def _refresh_supported_extensions(self) -> None:
        extensions = set(self.text_extensions)
        if self._ocr_enabled:
            extensions |= set(IMAGE_EXTENSIONS)
        self.supported_extensions = extensions

    # ── извлечение текста ────────────────────────────────────────────────
    def extract_text(self, path: str, encoding: str = "utf-8") -> str:
        text, _ = self.extract_text_ex(path, encoding)
        return text

    def extract_text_ex(self, path: str, encoding: str = "utf-8") -> tuple[str, dict]:
        """Возвращает текст файла и сведения о способе извлечения."""
        if not os.path.exists(path):
            raise FileNotFoundError(f"File not found: {path}")
        if not os.path.isfile(path):
            raise ValueError(f"Path is not a file: {path}")

        ext = os.path.splitext(path)[1].lower()
        if ext not in self.supported_extensions:
            supported = ", ".join(sorted(self.supported_extensions))
            raise ValueError(f"Unsupported file type: {ext}. Supported: {supported}")

        self.logger.info("Extracting text from %s", path)

        if ext in IMAGE_EXTENSIONS:
            return self._read_image(path)
        if ext == ".txt":
            return self._read_txt(path, encoding), {"method": "text"}
        if ext == ".docx":
            return self._read_docx(path), {"method": "text"}
        if ext == ".pdf":
            return self._read_pdf_ex(path)
        raise ValueError(f"Unsupported file type: {ext}")

    def _read_image(self, path: str) -> tuple[str, dict]:
        """Распознаёт текст на изображении через OCR."""
        if not self._ocr_enabled:
            raise ValueError("Распознавание изображений (OCR) отключено в настройках")

        try:
            result = self._ocr_reader.extract_text_ex(path)
        except OcrUnavailableError as exc:
            raise ValueError(f"OCR недоступен: {exc}") from exc
        except OcrError as exc:
            raise ValueError(str(exc)) from exc

        info = result.as_info()
        text = f"[Текст распознан с изображения, {os.path.basename(path)}]\n{result.text}"
        return text, info

    def _read_txt(self, path: str, encoding: str) -> str:
        with open(path, "r", encoding=encoding, errors="replace") as file:
            return file.read()

    def _read_docx(self, path: str) -> str:
        doc = Document(path)
        parts: list[str] = []

        for paragraph in doc.paragraphs:
            if paragraph.text.strip():
                parts.append(paragraph.text)

        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    if cell.text.strip():
                        parts.append(cell.text)

        return "\n".join(parts)

    def _read_pdf(self, path: str) -> str:
        return self._read_pdf_ex(path)[0]

    def _read_pdf_ex(self, path: str) -> tuple[str, dict]:
        """Извлекает текстовый слой PDF, при его отсутствии — распознаёт страницы."""
        reader = pypdf.PdfReader(path)
        parts: list[str] = []

        for page_num, page in enumerate(reader.pages, 1):
            try:
                page_text = page.extract_text()
            except Exception as exc:
                self.logger.warning("Failed to extract text from page %s of %s: %s", page_num, path, exc)
                continue

            if page_text and page_text.strip():
                parts.append(f"[Page {page_num}]\n{page_text}")
            else:
                self.logger.warning("No text extracted from page %s of %s", page_num, path)

        if parts:
            return "\n\n".join(parts), {"method": "text", "pages": len(parts)}

        # Текстового слоя нет — пробуем OCR.
        if self._ocr_enabled and self._ocr_reader.config.pdf_ocr:
            return self._read_pdf_with_ocr(path)

        raise ValueError(f"No text could be extracted from PDF: {path}")

    def _read_pdf_with_ocr(self, path: str) -> tuple[str, dict]:
        """Распознаёт страницы PDF, в котором нет текстового слоя (сканы)."""
        try:
            import pypdfium2 as pdfium
        except Exception as exc:  # noqa: BLE001
            raise ValueError(
                "В PDF нет текстового слоя, а для OCR страниц нужен пакет pypdfium2 "
                "(pip install pypdfium2)"
            ) from exc

        max_pages = self._ocr_reader.config.pdf_max_pages
        self.logger.info("PDF без текстового слоя, запускаю OCR: %s", path)

        try:
            document = pdfium.PdfDocument(path)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"Не удалось открыть PDF {os.path.basename(path)}: {exc}") from exc

        parts: list[str] = []
        warnings: list[str] = []
        engines: list[str] = []
        try:
            total = len(document)
            for index in range(min(total, max_pages)):
                page = document[index]
                try:
                    bitmap = page.render(scale=2.0)
                    image = bitmap.to_pil()
                except Exception as exc:  # noqa: BLE001
                    warnings.append(f"страница {index + 1}: не удалось отрисовать ({exc})")
                    continue
                try:
                    ocr_result = self._ocr_reader.extract_from_images(
                        [image], label=f"{path}#{index + 1}"
                    )
                except OcrError as exc:
                    warnings.append(f"страница {index + 1}: {exc}")
                    continue
                if ocr_result.engine and ocr_result.engine not in engines:
                    engines.append(ocr_result.engine)
                page_text = ocr_result.text.strip()
                if page_text:
                    parts.append(f"[Страница {index + 1}]\n{page_text}")
            if total > max_pages:
                warnings.append(f"Обработаны первые {max_pages} страниц из {total}")
        finally:
            close = getattr(document, "close", None)
            if callable(close):
                close()

        if not parts:
            detail = "; ".join(warnings) if warnings else "текст не обнаружен"
            raise ValueError(f"Не удалось распознать PDF {os.path.basename(path)}: {detail}")

        info = {
            "method": "ocr",
            "engine": engines[0] if engines else "",
            "images": len(parts),
            "pages": len(parts),
        }
        if warnings:
            info["warnings"] = warnings
        header = f"[Текст распознан со скана PDF, {os.path.basename(path)}]"
        return f"{header}\n" + "\n\n".join(parts), info

    def get_file_info(self, path: str) -> dict:
        if not os.path.exists(path):
            return {"error": "File not found"}

        stat = os.stat(path)
        ext = os.path.splitext(path)[1].lower()
        return {
            "path": path,
            "filename": os.path.basename(path),
            "extension": ext,
            "size_bytes": stat.st_size,
            "size_kb": round(stat.st_size / 1024, 2),
            "supported": ext in self.supported_extensions,
            "last_modified": stat.st_mtime,
        }

    def is_supported(self, path: str) -> bool:
        return os.path.splitext(path)[1].lower() in self.supported_extensions


def quick_read(path: str) -> str:
    return FileReader().extract_text(path)

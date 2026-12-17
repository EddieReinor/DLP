from .logging_config import setup_logging
from .policy import Policy
from .settings import AppSettings, load_settings

__all__ = [
    "AppSettings",
    "FileReader",
    "IMAGE_EXTENSIONS",
    "OcrConfig",
    "OcrError",
    "OcrReader",
    "OcrUnavailableError",
    "Policy",
    "SimpleDLPEngine",
    "create_default_config",
    "default_config",
    "load_settings",
    "ocr_status",
    "quick_read",
    "setup_logging",
]


def __getattr__(name: str):
    if name in {"SimpleDLPEngine", "create_default_config", "default_config"}:
        from .engine import SimpleDLPEngine, create_default_config, default_config

        return {
            "SimpleDLPEngine": SimpleDLPEngine,
            "create_default_config": create_default_config,
            "default_config": default_config,
        }[name]

    if name in {"FileReader", "quick_read"}:
        from .file_reader import FileReader, quick_read

        return {
            "FileReader": FileReader,
            "quick_read": quick_read,
        }[name]

    if name in {"IMAGE_EXTENSIONS", "OcrConfig", "OcrError", "OcrReader", "OcrUnavailableError", "ocr_status"}:
        from . import ocr_reader

        return {
            "IMAGE_EXTENSIONS": ocr_reader.IMAGE_EXTENSIONS,
            "OcrConfig": ocr_reader.OcrConfig,
            "OcrError": ocr_reader.OcrError,
            "OcrReader": ocr_reader.OcrReader,
            "OcrUnavailableError": ocr_reader.OcrUnavailableError,
            "ocr_status": ocr_reader.ocr_status,
        }[name]

    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

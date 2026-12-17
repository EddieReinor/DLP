import csv
import logging
import os
from datetime import datetime
from typing import Optional

import requests
import yaml
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
import spacy

from dlp_core.intl_ids import foreign_policy_defaults
from dlp_core.detection import (
    DEFAULT_DISABLED_RECOGNIZERS,
    build_recognizers,
    normalize_ocr_text,
    resolve_overlaps,
)
from dlp_core.file_reader import FileReader
from dlp_core.policy import Policy
from dlp_core.scanning import collect_files, write_sanitized_copy
from dlp_storage import DLPStorage


class LocalNoOpNlpEngine(NlpEngine):
    def __init__(self) -> None:
        self.nlp = spacy.blank("en")
        self._loaded = True

    def load(self) -> None:
        self._loaded = True

    def is_loaded(self) -> bool:
        return self._loaded

    def process_text(self, text: str, language: str) -> NlpArtifacts:
        doc = self.nlp.make_doc(text)
        tokens_indices = [token.idx for token in doc]
        lemmas = [token.text.lower() for token in doc]
        return NlpArtifacts([], doc, tokens_indices, lemmas, self, language)

    def process_batch(self, texts, language: str, batch_size: int = 1, n_process: int = 1, **kwargs):
        for text in texts:
            yield text, self.process_text(text, language)

    def is_stopword(self, word: str, language: str) -> bool:
        return word.lower() in self.nlp.Defaults.stop_words

    def is_punct(self, word: str, language: str) -> bool:
        return all(char in ".,;:!?()[]{}\"'" for char in word)

    def get_supported_entities(self) -> list[str]:
        return []

    def get_supported_languages(self) -> list[str]:
        return ["en", "ru"]


def default_config() -> dict:
    config = {
        "operators": {
            "DEFAULT": {"type": "replace", "new_value": "<REDACTED>"},
            "CREDIT_CARD": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 12,
                "from_end": True,
            },
            "EMAIL_ADDRESS": {"type": "redact"},
            "PASSWORD": {"type": "replace", "new_value": "<PASSWORD>"},
            "PHONE_NUMBER": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 7,
                "from_end": False,
            },
            "RU_PHONE_NUMBER": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 7,
                "from_end": False,
            },
            "US_SSN": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 9,
                "from_end": True,
            },
            "RU_PASSPORT": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 8,
                "from_end": True,
            },
            "RU_SNILS": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 9,
                "from_end": True,
            },
            "RU_INN": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 8,
                "from_end": True,
            },
            "RU_OGRN": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 9,
                "from_end": True,
            },
            "RU_OGRNIP": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 11,
                "from_end": True,
            },
            "RU_KPP": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 5,
                "from_end": True,
            },
            "RU_BIK": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 5,
                "from_end": True,
            },
            "RU_ACCOUNT": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 16,
                "from_end": True,
            },
            "RU_FIO": {
                "type": "replace",
                "new_value": "<ФИО>",
            },
            "API_KEY": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 8,
                "from_end": True,
            },
            "PRIVATE_KEY": {
                "type": "replace",
                "new_value": "<PRIVATE_KEY>",
            },
            "IBAN_CODE": {
                "type": "mask",
                "masking_char": "*",
                "chars_to_mask": 12,
                "from_end": True,
            },
        },
        "policy_rules": {
            "CREDIT_CARD": 0,
            "US_SSN": 0,
            "RU_PASSPORT": 0,
            "RU_SNILS": 0,
            "RU_INN": 0,
            "RU_OGRN": 0,
            "RU_OGRNIP": 0,
            "RU_KPP": 0,
            "RU_BIK": 0,
            "RU_ACCOUNT": 0,
            "RU_FIO": 0,
            "PASSWORD": 0,
            "EMAIL_ADDRESS": 0,
            "PHONE_NUMBER": 0,
            "RU_PHONE_NUMBER": 0,
            "API_KEY": 0,
            "PRIVATE_KEY": 0,
            "IBAN_CODE": 0,
        },
        "policy_actions": {
            "CREDIT_CARD": "block",
            "US_SSN": "block",
            "RU_PASSPORT": "block",
            "RU_SNILS": "block",
            "RU_INN": "block",
            "RU_OGRN": "block",
            "RU_OGRNIP": "block",
            "RU_KPP": "mask",
            "RU_BIK": "mask",
            "RU_ACCOUNT": "block",
            "RU_FIO": "mask",
            "PASSWORD": "block",
            "EMAIL_ADDRESS": "block",
            "PHONE_NUMBER": "block",
            "RU_PHONE_NUMBER": "block",
            "API_KEY": "mask",
            "PRIVATE_KEY": "block",
            "IBAN_CODE": "block",
        },
        "custom_patterns": [],
        "languages": ["en", "ru"],
        "anonymization_enabled": True,
        "alert_on_block": True,
        "detection": {
            "min_score": 0.3,
            "disabled_recognizers": list(DEFAULT_DISABLED_RECOGNIZERS),
        },
        "ocr": {
            "enabled": True,
            "engine": "auto",
            "languages": ["ru", "en"],
            "tesseract_cmd": None,
            "preprocess": True,
            "max_image_side": 4200,
            "upscale_below": 1200,
            "multi_pass": True,
            "max_variants": 3,
            "upscale_target": 2200,
            "language_retry": True,
            "save_steps": True,
            "steps_dir": "ocr_preprocess",
            "pdf_ocr": True,
            "pdf_max_pages": 30,
        },
        "performance": {
            "max_file_size_mb": 100,
            "timeout_seconds": 30,
        },
    }

    # Иностранные типы: операторы и политика.
    foreign = foreign_policy_defaults()
    config["operators"].update(foreign["operators"])
    config["policy_rules"].update(foreign["policy_rules"])
    config["policy_actions"].update(foreign["policy_actions"])
    return config


class SimpleDLPEngine:
    def __init__(
        self,
        config_path: str = "dlp_config.yaml",
        webhook_url: str | None = None,
        storage: DLPStorage | None = None,
        file_reader: FileReader | None = None,
    ) -> None:
        self.file_reader = file_reader or FileReader()
        self.storage = storage or DLPStorage()
        self.webhook_url = webhook_url
        self.logger = logging.getLogger("SimpleDLPEngine")
        self.config_path = config_path

        self.config = self._load_config(config_path)
        self._config_mtime_ns = self._get_config_mtime_ns()
        self._apply_ocr_config()
        self.languages = self.config.get("languages", ["en", "ru"])
        self.analyzer = AnalyzerEngine(nlp_engine=LocalNoOpNlpEngine(), supported_languages=self.languages)
        self._disabled_recognizers = self._detection_disabled_list()
        self._remove_disabled_recognizers()
        self._setup_detection_recognizers()
        self._setup_custom_recognizers()
        self.anonymizer = AnonymizerEngine()
        self.operators = self._setup_operators()
        self.policy = Policy(
            self.config.get("policy_rules", {}),
            self.config.get("policy_actions"),
        )

    def _load_config(self, config_path: str) -> dict:
        config = default_config()
        if not os.path.exists(config_path):
            self.logger.warning("Config file not found: %s. Using defaults.", config_path)
            return config

        try:
            loaded = self._read_config_file(config_path)
        except Exception as exc:
            self.logger.error("Failed to load config %s: %s", config_path, exc)
            return config

        config.update(loaded)
        return config

    def _read_config_file(self, config_path: str) -> dict:
        with open(config_path, "r", encoding="utf-8") as file:
            loaded = yaml.safe_load(file) or {}
        if not isinstance(loaded, dict):
            return {}
        return loaded

    def _get_config_mtime_ns(self) -> int | None:
        try:
            return os.stat(self.config_path).st_mtime_ns
        except OSError:
            return None

    def reload_config_if_changed(self) -> bool:
        current_mtime = self._get_config_mtime_ns()
        if current_mtime == self._config_mtime_ns:
            return False

        if current_mtime is None:
            self.logger.warning("Config file disappeared: %s", self.config_path)
            self._config_mtime_ns = current_mtime
            return False

        try:
            loaded = self._read_config_file(self.config_path)
        except Exception as exc:
            self.logger.error("Failed to reload config %s: %s", self.config_path, exc)
            return False

        new_config = default_config()
        new_config.update(loaded)
        self._apply_runtime_config(new_config)
        self._config_mtime_ns = current_mtime
        self.logger.info("Reloaded DLP runtime config: %s", self.config_path)
        return True

    def _apply_runtime_config(self, config: dict) -> None:
        self.config = config
        self._apply_ocr_config()
        self.operators = self._setup_operators()
        self.policy = Policy(
            self.config.get("policy_rules", {}),
            self.config.get("policy_actions"),
        )

    def _apply_ocr_config(self) -> None:
        """Передаёт секцию ``ocr`` в FileReader, управляющий распознаванием."""
        configure = getattr(self.file_reader, "configure_ocr", None)
        if callable(configure):
            try:
                configure(self.config.get("ocr"))
            except Exception as exc:  # noqa: BLE001
                self.logger.error("Failed to apply OCR settings: %s", exc)

    def _setup_operators(self) -> dict:
        operators = {}
        for entity_type, operator_config in self.config.get("operators", {}).items():
            if not isinstance(operator_config, dict):
                continue

            operator_type = operator_config.get("type", "replace")
            params = {key: value for key, value in operator_config.items() if key != "type"}
            operators[entity_type] = OperatorConfig(operator_type, params)
        return operators

    def _setup_custom_recognizers(self) -> None:
        for pattern_config in self.config.get("custom_patterns", []):
            try:
                pattern = Pattern(
                    name=pattern_config["name"],
                    regex=pattern_config["regex"],
                    score=pattern_config.get("score", 0.5),
                )
                recognizer = PatternRecognizer(
                    supported_entity=pattern_config["entity"],
                    patterns=[pattern],
                    context=pattern_config.get("context", []),
                    supported_language=pattern_config.get("language", "en"),
                )
                self.analyzer.registry.add_recognizer(recognizer)
            except Exception as exc:
                self.logger.error("Failed to add custom recognizer %s: %s", pattern_config, exc)

    # ── правила распознавания ──────────────────────────────────────────────

    def _detection_disabled_list(self) -> list[str]:
        """Какие распознаватели Presidio отключить (секция ``detection``)."""
        detection = self.config.get("detection") or {}
        configured = detection.get("disabled_recognizers")
        if configured is None:
            configured = DEFAULT_DISABLED_RECOGNIZERS
        return [str(item) for item in configured]

    def _remove_disabled_recognizers(self) -> None:
        for language in self.languages:
            for name in self._disabled_recognizers:
                try:
                    self.analyzer.registry.remove_recognizer(name, language=language)
                except Exception:  # noqa: BLE001 - распознавателя может не быть
                    self.logger.debug("Recognizer %s is not registered for %s", name, language)

    def _setup_detection_recognizers(self) -> None:
        """Добавляет правила из ``dlp_core.detection`` (шаблоны + проверки)."""
        added = 0
        for recognizer in build_recognizers(self.languages):
            try:
                self.analyzer.registry.add_recognizer(recognizer)
                added += 1
            except Exception as exc:  # noqa: BLE001
                self.logger.error("Failed to add recognizer %s: %s", recognizer.name, exc)
        self.logger.info("Загружено правил распознавания: %s", added)

    @property
    def min_score(self) -> float:
        """Минимальная уверенность, ниже которой совпадение отбрасывается."""
        detection = self.config.get("detection") or {}
        try:
            return float(detection.get("min_score", 0.3))
        except (TypeError, ValueError):
            return 0.3

    def inspect_text(self, text: str, source: str = "unknown", persist: bool = True) -> dict:
        start_time = datetime.now()
        if not text or not text.strip():
            return {
                "status": "EMPTY",
                "violations": [],
                "sanitized_data": text,
                "original_text": text,
                "source": source,
                "processing_time": 0,
            }

        analysis_text = normalize_ocr_text(text)
        try:
            analyzer_results = self._analyze_all_languages(analysis_text)
        except Exception as exc:
            self.logger.error("Analysis failed for %s: %s", source, exc)
            return {
                "status": "ERROR",
                "violations": [],
                "sanitized_data": text,
                "original_text": text,
                "source": source,
                "error": str(exc),
                "processing_time": (datetime.now() - start_time).total_seconds(),
            }

        processing_time = (datetime.now() - start_time).total_seconds()
        if not analyzer_results:
            result = {
                "status": "CLEAN",
                "violations": [],
                "sanitized_data": text,
                "original_text": text,
                "source": source,
                "processing_time": processing_time,
            }
        else:
            violations = [
                {
                    "type": item.entity_type,
                    "start": item.start,
                    "end": item.end,
                    "score": item.score,
                    "snippet": text[item.start:item.end],
                }
                for item in analyzer_results
            ]

            sanitized_text = text
            if self.config.get("anonymization_enabled", True):
                try:
                    anonymized = self.anonymizer.anonymize(
                        text=text,
                        analyzer_results=analyzer_results,
                        operators=self.operators,
                    )
                    sanitized_text = anonymized.text
                except Exception as exc:
                    self.logger.error("Anonymization failed for %s: %s", source, exc)

            policy_decision = self.policy.evaluate(violations, source)
            result = {
                "status": "VIOLATION",
                "violations": violations,
                "sanitized_data": sanitized_text,
                "original_text": text,
                "source": source,
                "policy_decision": policy_decision,
                "processing_time": processing_time,
            }

            if policy_decision["action"] == "block" and self.config.get("alert_on_block", True):
                self._send_alert(source, violations, policy_decision)

        if persist:
            try:
                self.storage.save_inspection(source, result)
            except Exception as exc:
                self.logger.error("Failed to save inspection result: %s", exc)

        return result

    def _analyze_all_languages(self, text: str):
        seen = set()
        results = []
        min_score = self.min_score
        for language in self.languages:
            try:
                language_results = self.analyzer.analyze(text=text, language=language)
            except ValueError as exc:
                self.logger.warning("Skipping unsupported language %s: %s", language, exc)
                continue
            except Exception as exc:  # noqa: BLE001 - один язык не должен ломать проверку
                self.logger.error("Analysis failed for language %s: %s", language, exc)
                continue

            for item in language_results:
                if item.score < min_score:
                    continue
                key = (item.entity_type, item.start, item.end)
                if key in seen:
                    continue
                seen.add(key)
                results.append(item)

        return resolve_overlaps(results)

    def inspect_file(self, file_path: str) -> dict:
        max_size_mb = self.config.get("performance", {}).get("max_file_size_mb", 100)
        if os.path.exists(file_path):
            file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
            if file_size_mb > max_size_mb:
                return {
                    "status": "ERROR",
                    "violations": [],
                    "sanitized_data": "",
                    "source": file_path,
                    "error": (
                        f"Файл слишком большой: {file_size_mb:.1f} МБ "
                        f"(предел {max_size_mb} МБ, параметр performance.max_file_size_mb)"
                    ),
                    "processing_time": 0,
                    "extraction": {},
                }

        try:
            text, extraction = self._extract_text(file_path)
            result = self.inspect_text(text, source=file_path)
            if extraction:
                result["extraction"] = extraction
            return result
        except Exception as exc:
            self.logger.error("Error reading file %s: %s", file_path, exc)
            return {
                "status": "ERROR",
                "violations": [],
                "sanitized_data": "",
                "source": file_path,
                "error": str(exc),
            }

    def _extract_text(self, file_path: str) -> tuple[str, dict]:
        """Извлекает текст файла вместе со сведениями об источнике текста."""
        extract_ex = getattr(self.file_reader, "extract_text_ex", None)
        if callable(extract_ex):
            text, info = extract_ex(file_path)
            return text, info or {"method": "text"}

        return self.file_reader.extract_text(file_path), {"method": "text"}

    def scan_directory(
        self,
        directory: str,
        output_report: str = "dlp_report.csv",
        sanitize_files: bool = True,
        sanitized_dir: str = "sanitized",
        extensions: Optional[list[str]] = None,
    ) -> list[dict]:
        report_rows = []
        if sanitize_files:
            os.makedirs(sanitized_dir, exist_ok=True)

        allowed_extensions = extensions or sorted(self.file_reader.supported_extensions)
        excluded = [sanitized_dir] if sanitize_files else []
        for full_path in collect_files(directory, allowed_extensions, excluded):
            result = self.inspect_file(full_path)
            extraction = result.get("extraction", {})

            sanitized_path = ""
            if sanitize_files and result["status"] == "VIOLATION":
                rel_path = os.path.relpath(full_path, directory)
                safe_path = os.path.splitext(os.path.join(sanitized_dir, rel_path))[0] + ".txt"
                sanitized_path = write_sanitized_copy(result, safe_path)

            report_rows.append(
                {
                    "file": full_path,
                    "status": result["status"],
                    "violation_count": len(result.get("violations", [])),
                    "violation_types": ", ".join(
                        sorted({violation["type"] for violation in result.get("violations", [])})
                    ),
                    "policy_action": result.get("policy_decision", {}).get("action", "N/A"),
                    "sanitized_path": sanitized_path,
                    "extraction": extraction.get("method", "text"),
                    "ocr_engine": extraction.get("engine", ""),
                    "processing_time": result.get("processing_time", 0),
                }
            )

        if report_rows:
            with open(output_report, "w", newline="", encoding="utf-8") as file_obj:
                writer = csv.DictWriter(file_obj, fieldnames=report_rows[0].keys())
                writer.writeheader()
                writer.writerows(report_rows)

        return report_rows

    def _send_alert(self, source: str, violations: list, policy_decision: dict) -> None:
        if not self.webhook_url:
            return

        payload = {
            "timestamp": datetime.now().isoformat(),
            "source": source,
            "severity": policy_decision.get("severity", "CRITICAL"),
            "violation_count": len(violations),
            "policy_action": policy_decision["action"],
            "policy_reason": policy_decision["reason"],
            "violations": [
                {
                    "type": violation["type"],
                    "score": violation["score"],
                    "snippet": violation.get("snippet", "")[:100],
                }
                for violation in violations[:10]
            ],
            "message": f"Critical data violation detected in {source}",
        }

        try:
            requests.post(
                self.webhook_url,
                json=payload,
                timeout=5,
                headers={"Content-Type": "application/json"},
            )
        except Exception as exc:
            self.logger.error("Failed to send alert: %s", exc)

    def get_statistics(self, days: int = 7) -> dict:
        return self.storage.get_statistics(days)

    def export_sanitized(self, file_path: str, output_path: str) -> bool:
        try:
            result = self.inspect_file(file_path)
            if result["status"] not in ["VIOLATION", "CLEAN"]:
                return False
            with open(output_path, "w", encoding="utf-8") as file_obj:
                file_obj.write(result["sanitized_data"])
            return True
        except Exception as exc:
            self.logger.error("Failed to export sanitized file: %s", exc)
            return False

    def get_config(self) -> dict:
        return self.config.copy()

    def update_config(self, updates: dict) -> None:
        new_config = self.config.copy()
        new_config.update(updates)
        self._apply_runtime_config(new_config)

    def save_config(self, config_path: str | None = None) -> None:
        target_path = config_path or self.config_path
        self.config["policy_rules"] = self.policy.export_rules()
        self.config["policy_actions"] = self.policy.export_actions()
        with open(target_path, "w", encoding="utf-8") as file_obj:
            yaml.safe_dump(self.config, file_obj, allow_unicode=True, sort_keys=False)
        if os.path.abspath(target_path) == os.path.abspath(self.config_path):
            self._config_mtime_ns = self._get_config_mtime_ns()

    def close(self) -> None:
        if self.storage:
            self.storage.close()


def create_default_config(config_path: str = "dlp_config.yaml") -> None:
    with open(config_path, "w", encoding="utf-8") as file_obj:
        yaml.dump(default_config(), file_obj, allow_unicode=True, default_flow_style=False)

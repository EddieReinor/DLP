"""Базовый распознаватель: шаблон, проверка значения и слова-подсказки."""

from __future__ import annotations

import re
from typing import Callable, Iterable, Optional, Sequence

import regex

from presidio_analyzer import Pattern, RecognizerResult
from presidio_analyzer.pattern_recognizer import PatternRecognizer


DEFAULT_FLAGS = int(regex.DOTALL | regex.MULTILINE)

#: Буквы-двойники, которые OCR путает с цифрами и латиницей.
HOMOGLYPHS = str.maketrans(
    {
        "О": "0",
        "о": "0",
        "З": "3",
        "з": "3",
        "І": "1",
        "і": "1",
        "O": "0",
        "o": "0",
        "I": "1",
        "l": "1",
        "С": "C",
        "с": "c",
    }
)

LOOKALIKE = frozenset("ОоЗзІіOoIlСс")


def normalise_token(token: str) -> str:
    """Заменяет буквы-двойники, если токен похож на номер."""
    alnum = [char for char in token if char.isalnum()]
    if not alnum:
        return token

    digits = sum(1 for char in alnum if char.isdigit())
    lookalikes = sum(1 for char in alnum if char in LOOKALIKE)
    if digits >= 2 and (digits + lookalikes) / len(alnum) >= 0.6:
        return token.translate(HOMOGLYPHS)
    return token


def digits_only(value: str) -> str:
    return re.sub(r"\D", "", value or "")


# ── распознаватель с проверкой значения и контекстом ─────────────────────

Validator = Callable[[str], Optional[bool]]


class SmartPatternRecognizer(PatternRecognizer):
    """Распознаватель, который отбрасывает случайные совпадения.

    * ``validator`` возвращает ``True`` (значение корректно), ``False``
      (некорректно) или ``None`` (проверки нет).
    * Сильный шаблон (score >= ``min_strong_score``) принимается всегда.
    * Слабый шаблон принимается только при слове-подсказке рядом.
    * Некорректное значение принимается только при метке вплотную
      (``label_window``) — так ловятся опечатка и ошибка OCR в подписанном поле.
    """

    def __init__(
        self,
        supported_entity: str,
        patterns: Sequence[Pattern],
        context: Iterable[str] = (),
        name: Optional[str] = None,
        supported_language: str = "ru",
        validator: Optional[Validator] = None,
        weak_score: float = 0.35,
        min_strong_score: float = 0.5,
        context_window: int = 60,
        context_threshold: int = 40,
        label_window: int = 25,
        require_context_if_separated: bool = False,
        require_context: bool = False,
        drop_invalid: bool = False,
        global_regex_flags: int = DEFAULT_FLAGS,
    ) -> None:
        super().__init__(
            supported_entity=supported_entity,
            name=name or f"{supported_entity.lower()}_recognizer",
            supported_language=supported_language,
            patterns=list(patterns),
            context=list(context),
            global_regex_flags=global_regex_flags,
        )
        self.validator = validator
        self.weak_score = weak_score
        self.min_strong_score = min_strong_score
        self.context_window = context_window
        self.context_threshold = context_threshold
        self.label_window = label_window
        self.require_context_if_separated = require_context_if_separated
        self.require_context = require_context
        self.drop_invalid = drop_invalid

    def context_distance(self, text: str, start: int, end: int) -> Optional[int]:
        """Минимальное расстояние до слова-подсказки в пределах строки."""
        if not self.context:
            return None

        span = text[start:end].lower()
        left_raw = text[max(0, start - self.context_window):start].lower()
        right_raw = text[end:end + self.context_window].lower()
        between_left = left_raw.split("\n")[-1]
        between_right = right_raw.split("\n")[0]

        best: Optional[int] = None
        for word in self.context:
            needle = word.lower()
            if needle in span:
                return 0

            position = between_left.rfind(needle)
            if position != -1:
                distance = len(between_left) - position - len(needle)
                best = distance if best is None else min(best, distance)

            position = between_right.find(needle)
            if position != -1:
                best = position if best is None else min(best, position)

        return best

    def label_before(self, text: str, start: int) -> bool:
        """Проверяет, стоит ли метка непосредственно перед значением."""
        if not self.context:
            return False

        left = text[max(0, start - self.label_window):start].lower()
        left = left.split("\n")[-1]
        for word in self.context:
            needle = word.lower()
            index = left.rfind(needle)
            if index == -1:
                continue
            gap = left[index + len(needle):]
            if re.search(r"[0-9a-zа-яё]", gap):
                continue
            return True
        return False

    def analyze(  # noqa: D102 - переопределение API Presidio
        self,
        text: str,
        entities: list,
        nlp_artifacts=None,
        regex_flags: Optional[int] = None,
    ) -> list[RecognizerResult]:
        results = super().analyze(text, entities, nlp_artifacts, regex_flags)
        kept: list[RecognizerResult] = []

        for result in results:
            value = text[result.start:result.end]
            verdict = self.validator(value) if self.validator else None
            distance = self.context_distance(text, result.start, result.end)
            has_context = distance is not None and distance <= self.context_threshold
            has_label = self.label_before(text, result.start)

            if (
                self.require_context_if_separated
                and not has_context
                and re.search(r"[^\d]", value)
            ):
                # Число с пробелами без метки — обычно телефон или номер заказа.
                continue

            if verdict is False:
                if self.drop_invalid:
                    continue
                if has_label:
                    result.score = self.weak_score
                    kept.append(result)
                continue

            if self.require_context and not has_context:
                continue

            if verdict is True:
                result.score = max(result.score, 0.9)
                kept.append(result)
                continue

            if result.score < self.min_strong_score and not has_context:
                continue
            if has_context and result.score < 0.9:
                result.score = min(0.95, result.score + 0.3)
            kept.append(result)

        return kept


def make_pattern(name: str, text: str, score: float) -> Pattern:
    return Pattern(name=name, regex=text, score=score)

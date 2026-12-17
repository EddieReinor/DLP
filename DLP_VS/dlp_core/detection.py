"""Правила обнаружения конфиденциальных данных.

Каждое правило задаёт тип данных, шаблон, контекстные слова и при необходимости
проверку значения (контрольную сумму или формат).
"""

from __future__ import annotations

import logging
import re
from typing import Callable, Iterable, Optional, Sequence

import regex

from presidio_analyzer import Pattern, RecognizerResult

from dlp_core.recognizer_base import (
    DEFAULT_FLAGS,
    SmartPatternRecognizer,
    digits_only,
    make_pattern as _pattern,
    normalise_token,
)
from dlp_core.intl_ids import build_intl_recognizers

LOGGER = logging.getLogger("DLPDetection")

#: Распознаватели Presidio, отключённые по умолчанию.
DEFAULT_DISABLED_RECOGNIZERS: tuple[str, ...] = (
    "UrlRecognizer",
    "UsBankRecognizer",
    "UsLicenseRecognizer",
    "UsItinRecognizer",
    "UsPassportRecognizer",
    "NhsRecognizer",
    "MedicalLicenseRecognizer",
    "DateRecognizer",
    "SpacyRecognizer",
    "IpRecognizer",
    "MacAddressRecognizer",
    "UuidRecognizer",
    "PhoneRecognizer",
    "EmailRecognizer",
    "UsSsnRecognizer",
)

#: Приоритет типов при наложении совпадений: чем выше в списке, тем важнее.
ENTITY_PRIORITY: tuple[str, ...] = (
    "PRIVATE_KEY",
    "API_KEY",
    "PASSWORD",
    "PASSPORT_MRZ",
    "FOREIGN_PASSPORT",
    "RU_PASSPORT",
    "RU_OGRNIP",
    "RU_OGRN",
    "CREDIT_CARD",
    "RU_SNILS",
    "RU_INN",
    "US_SSN",
    "US_ITIN",
    "US_EIN",
    "US_BANK_ROUTING",
    "UK_NHS",
    "UK_NINO",
    "IBAN_CODE",
    "DE_TAX_ID",
    "FR_INSEE",
    "ES_DNI",
    "ES_NIE",
    "IT_CODICE_FISCALE",
    "PL_PESEL",
    "NL_BSN",
    "SE_PERSONNUMMER",
    "CA_SIN",
    "AU_TFN",
    "RU_ACCOUNT",
    "RU_KPP",
    "RU_BIK",
    "EMAIL_ADDRESS",
    "RU_FIO",
    "FOREIGN_NAME",
    "US_DRIVER_LICENSE",
    "SWIFT_BIC",
    "RU_PHONE_NUMBER",
    "PHONE_NUMBER",
)

_PRIORITY_INDEX = {name: index for index, name in enumerate(ENTITY_PRIORITY)}

# ── слова-подсказки ──────────────────────────────────────────────────────

PHONE_CONTEXT = (
    "телефон", "тел.", "тел:", "тел.", "моб", "сотов", "phone", "mobile",
    "contact", "контакт", "звон", "whatsapp", "telegram", "viber",
)

PASSPORT_CONTEXT = (
    "паспорт", "passport", "серия", "выдан", "выдача", "документ",
    "код подразделения", "удостоверение", "прописка", "регистрац",
)

INN_CONTEXT = (
    "инн", "налогоплательщик", "налоговый номер",
    "идентификационный номер налогоплательщика",
)

SNILS_CONTEXT = (
    "снилс", "страховой номер", "пенсионный", "страховое свидетельство", "ипс",
)

OGRN_CONTEXT = ("огрн", "огрнип", "основной государственный регистрационный")
BIK_CONTEXT = ("бик", "банк", "корреспондент", "к/с")
KPP_CONTEXT = ("кпп", "код причины", "налоговый орган")
ACCOUNT_CONTEXT = (
    "р/с", "р.с.", "расчетный", "расчётный", "лицевой", "счет", "счёт",
)

FIO_CONTEXT = ("фио", "гражданин", "гражданка", "подписал", "заказчик", "исполнитель")

SECRET_CONTEXT = (
    "пароль", "password", "passwd", "pwd", "пин", "pin", "секрет", "secret",
    "token", "токен", "api", "ключ", "key", "bearer", "authorization",
)


# ── контрольные суммы ────────────────────────────────────────────────────

def is_valid_inn(digits: str) -> bool:
    """ИНН: 10 знаков — организация, 12 — ИП/физлицо."""
    if not digits.isdigit():
        return False

    if len(digits) == 10:
        weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        check = sum(int(d) * w for d, w in zip(digits, weights)) % 11 % 10
        return check == int(digits[9])

    if len(digits) == 12:
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = sum(int(d) * w for d, w in zip(digits[:10], w11)) % 11 % 10
        c12 = sum(int(d) * w for d, w in zip(digits, w12)) % 11 % 10
        return c11 == int(digits[10]) and c12 == int(digits[11])

    return False


def is_valid_snils(digits: str) -> bool:
    """СНИЛС: 9 знаков номера + 2 знака контрольного числа."""
    if not digits.isdigit() or len(digits) != 11:
        return False

    number, check = digits[:9], int(digits[9:])
    total = sum(int(d) * (9 - i) for i, d in enumerate(number))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        expected = total % 101
        if expected in (100, 101):
            expected = 0
    return expected == check


def is_valid_ogrn(digits: str) -> bool:
    """ОГРН: 13 знаков, контрольная цифра — остаток от деления на 11."""
    if not digits.isdigit() or len(digits) != 13:
        return False
    return int(digits[:12]) % 11 % 10 == int(digits[12])


def is_valid_ogrnip(digits: str) -> bool:
    """ОГРНИП: 15 знаков, контрольная цифра — остаток от деления на 13."""
    if not digits.isdigit() or len(digits) != 15:
        return False
    return int(digits[:14]) % 13 % 10 == int(digits[14])


def is_valid_luhn(digits: str) -> bool:
    """Номер банковской карты по алгоритму Луна."""
    if not digits.isdigit() or not 12 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


#: Начальные цифры платёжных систем: Visa, MasterCard, МИР, Amex, JCB и др.
_CARD_PREFIXES = (
    "4",
    "51", "52", "53", "54", "55", "2221", "2222", "2223", "2224", "2225",
    "2226", "2227", "2228", "2229", "223", "224", "225", "226", "227", "228", "229",
    "2200", "2201", "2202", "2203", "2204",
    "34", "37",
    "30", "36", "38", "35",
    "6011", "65",
    "62", "67",
)


def is_valid_card_number(digits: str) -> bool:
    """Проверяет длину, алгоритм Луна и префикс платёжной системы."""
    if not is_valid_luhn(digits) or not 13 <= len(digits) <= 19:
        return False
    return digits.startswith(_CARD_PREFIXES)


def looks_like_password(span: str) -> bool:
    """Пароль должен быть похож на секрет, а не на слово «не указан»."""
    match = re.search(r"[:=]\s*['\"]?([^\s'\";,]+)", span)
    if match:
        value = match.group(1)
    else:
        match = re.search(
            r"(?i)(?:пароль|password|passwd|pwd|pass|пин|pin)\s+(?:от\s+\S+\s+)?([^\s]+)$",
            span.strip(),
        )
        value = match.group(1) if match else ""

    value = value.strip("'\"«» ")
    if len(value) < 4:
        return False
    return bool(re.search(r"[0-9!@#$%^&*()_+\-=\[\]{}<>?/|~`]", value))


def looks_like_phone(span: str) -> bool:
    return 7 <= len(digits_only(span)) <= 15


# ── валидаторы ───────────────────────────────────────────────────────────

def _inn_validator(value: str) -> bool:
    return is_valid_inn(digits_only(value))


def _snils_validator(value: str) -> bool:
    digits = digits_only(value)
    return digits != "0" * len(digits) and is_valid_snils(digits)


def _ogrn_validator(value: str) -> bool:
    return is_valid_ogrn(digits_only(value))


def _ogrnip_validator(value: str) -> bool:
    return is_valid_ogrnip(digits_only(value))


def _card_validator(value: str) -> bool:
    return is_valid_card_number(digits_only(value))


# ── правила: российские документы и реквизиты ────────────────────────────

def build_ru_recognizers(language: str = "ru") -> list[SmartPatternRecognizer]:
    return [
        SmartPatternRecognizer(
            supported_entity="RU_INN",
            supported_language=language,
            name="ru_inn",
            patterns=[
                # Пробелы и переносы допускаются: OCR может разрывать число.
                _pattern("inn10", r"(?<!\d)(?:\d[\s\-]?){9}\d(?!\d)", 0.6),
                _pattern("inn12", r"(?<!\d)(?:\d[\s\-]?){11}\d(?!\d)", 0.6),
            ],
            context=INN_CONTEXT,
            validator=_inn_validator,
            require_context_if_separated=True,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_SNILS",
            supported_language=language,
            name="ru_snils",
            patterns=[_pattern("snils", r"(?<!\d)(?:\d[\s\-]?){10}\d(?!\d)", 0.6)],
            context=SNILS_CONTEXT,
            validator=_snils_validator,
            require_context_if_separated=True,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_PASSPORT",
            supported_language=language,
            name="ru_passport",
            patterns=[
                _pattern(
                    "passport_with_label",
                    r"(?i:паспорт\w{0,3}|passport|серия|сер\.)\s*(?:рф)?\s*[:.]?\s*№?\s*"
                    r"(?<!\d)\d{2}[ \t]?\d{2}[\s\-–—]*(?:№|N|no)?\s*\d{6}(?!\d)",
                    0.85,
                ),
                # Серия и номер разделены пробелом или дефисом.
                _pattern("passport_bare", r"(?<!\d)\d{4}[ \t\-]\d{6}(?!\d)", 0.25),
            ],
            context=PASSPORT_CONTEXT,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_OGRN",
            supported_language=language,
            name="ru_ogrn",
            patterns=[
                _pattern("ogrn_labeled", r"(?i:огрн)\b\s*[:№]?\s*(?<!\d)\d{13}(?!\d)", 0.8),
            ],
            context=OGRN_CONTEXT,
            validator=_ogrn_validator,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_OGRNIP",
            supported_language=language,
            name="ru_ogrnip",
            patterns=[
                _pattern("ogrnip_labeled", r"(?i:огрнип)\b\s*[:№]?\s*(?<!\d)\d{15}(?!\d)", 0.8),
            ],
            context=OGRN_CONTEXT,
            validator=_ogrnip_validator,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_KPP",
            supported_language=language,
            name="ru_kpp",
            patterns=[
                _pattern(
                    "kpp_labeled",
                    r"(?i:кпп)\b\s*[:№]?\s*(?<![\dA-Z])\d{4}[0-9A-ZА-Я]{2}\d{3}(?![\dA-Z])",
                    0.75,
                ),
            ],
            context=KPP_CONTEXT,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_BIK",
            supported_language=language,
            name="ru_bik",
            patterns=[
                _pattern("bik_labeled", r"(?i:бик)\b\s*[:№]?\s*(?<!\d)04\d{7}(?!\d)", 0.75),
            ],
            context=BIK_CONTEXT,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_ACCOUNT",
            supported_language=language,
            name="ru_account",
            patterns=[
                _pattern(
                    "account_labeled",
                    r"(?i:р/с|р\.с\.|расчетный счет|расчётный счёт|расчетный счёт|"
                    r"расчётный счет|лицевой счет|лицевой счёт|счет|счёт)\s*[:№]?\s*"
                    r"(?<!\d)\d{20}(?!\d)",
                    0.75,
                ),
                _pattern(
                    "account_labeled_spaced",
                    r"(?i:р/с|р\.с\.|расчетный счет|расчётный счёт|лицевой счет|"
                    r"лицевой счёт|счет|счёт)\s*[:№]?\s*"
                    r"(?<!\d)\d{4}[ \t]\d{4}[ \t]\d{4}[ \t]\d{4}[ \t]\d{4}(?!\d)",
                    0.75,
                ),
            ],
            context=ACCOUNT_CONTEXT,
        ),
        SmartPatternRecognizer(
            supported_entity="RU_FIO",
            supported_language=language,
            name="ru_fio",
            patterns=[
                _pattern(
                    "fio_with_label",
                    r"(?i:фио|заказчик|исполнитель|сотрудник|клиент|пациент|владелец|"
                    r"получатель|плательщик|покупатель|продавец|работник|директор|"
                    r"ответственный|контактное лицо|представитель)\s*[:：]\s*"
                    r"([А-ЯЁ][а-яё\-]{1,20}(?:\s+[А-ЯЁ][а-яё\-]{1,20}){1,2})",
                    0.8,
                ),
                _pattern(
                    "fio_bare",
                    r"(?<![\w\-])[А-ЯЁ][а-яё\-]{2,20}\s+[А-ЯЁ][а-яё\-]{2,20}"
                    r"\s+[А-ЯЁ][а-яё\-]{2,20}(?![\w\-])",
                    0.25,
                ),
            ],
            context=FIO_CONTEXT,
            global_regex_flags=int(regex.DOTALL | regex.MULTILINE),
        ),
    ]


# ── правила: телефоны ────────────────────────────────────────────────────

def build_phone_recognizers(language: str = "ru") -> list[SmartPatternRecognizer]:
    return [
        SmartPatternRecognizer(
            supported_entity="RU_PHONE_NUMBER",
            supported_language=language,
            name="ru_phone_number",
            patterns=[
                _pattern(
                    "phone_with_country_code",
                    r"(?<!\d)(?:\+7|8|7)[ \t\-]?\(?\d{3}\)?[ \t\-]?\d{3}[ \t\-]?\d{2}"
                    r"[ \t\-]?\d{2}(?!\d)",
                    0.75,
                ),
                _pattern(
                    "phone_without_code",
                    r"(?<!\d)\d{3}[ \t\-]?\d{3}[ \t\-]?\d{2}[ \t\-]?\d{2}(?!\d)",
                    0.25,
                ),
            ],
            context=PHONE_CONTEXT,
        ),
        SmartPatternRecognizer(
            supported_entity="PHONE_NUMBER",
            supported_language=language,
            name="international_phone_recognizer",
            patterns=[
                # Международный номер распознаётся только с «+».
                _pattern("intl_phone", r"(?<![\d+])\+(?:[ \t\-]?\(?\d{1,4}\)?){3,6}(?!\d)", 0.7),
            ],
            validator=looks_like_phone,
            context=PHONE_CONTEXT,
        ),
    ]


# ── правила: e-mail и банковские карты ───────────────────────────────────

def build_email_recognizer(language: str = "ru") -> SmartPatternRecognizer:
    """E-mail без сетевых зависимостей: работает и с доменами .local/.corp."""
    return SmartPatternRecognizer(
        supported_entity="EMAIL_ADDRESS",
        supported_language=language,
        name="email_address_recognizer",
        patterns=[
            _pattern(
                "email",
                r"(?<![\w.%+\-])[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}"
                r"@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
                r"[A-Za-z]{2,24}(?![\w\-])",
                0.95,
            ),
            # Допускаем путаницу латиницы с кириллицей при OCR.
            _pattern(
                "email_ocr_tolerant",
                r"(?<![\w.%+\-])[A-Za-z0-9А-Яа-яЁё][\w.%+\-]{0,63}@"
                r"(?:[\w\-\\]+\.)+[A-Za-zА-Яа-яЁё]{2,24}(?![\w\-])",
                0.8,
            ),
        ],
        context=("email", "e-mail", "почта", "mail", "адрес"),
    )


def build_card_recognizer(language: str = "ru") -> SmartPatternRecognizer:
    """Номер банковской карты с проверкой по алгоритму Луна."""
    return SmartPatternRecognizer(
        supported_entity="CREDIT_CARD",
        supported_language=language,
        name="credit_card_recognizer",
        patterns=[
            _pattern(
                "card_spaced",
                r"(?<!\d)\d{4}[ \t\-]?\d{4}[ \t\-]?\d{4}[ \t\-]?\d{4}(?:[ \t\-]?\d{1,3})?(?!\d)",
                0.6,
            ),
            _pattern("card_plain", r"(?<!\d)\d{13,19}(?!\d)", 0.5),
        ],
        context=("карта", "card", "visa", "mastercard", "мир", "платеж"),
        validator=_card_validator,
    )


# ── правила: пароли, ключи, токены ───────────────────────────────────────

def build_secret_recognizers(language: str = "ru") -> list[SmartPatternRecognizer]:
    return [
        SmartPatternRecognizer(
            supported_entity="PASSWORD",
            supported_language=language,
            name="password_recognizer",
            patterns=[
                _pattern(
                    "password_with_separator",
                    r"(?i)(?:пароль|passw(?:or)?d|passwd|pwd|passphrase|пин[\s\-]?код|pin|"
                    r"код доступа|секретный код|секретное слово)\s*"
                    r"(?:от\s+[^:=\n]{1,20}?)?\s*[:=]\s*['\"]?[^\s'\";,]{4,}",
                    0.85,
                ),
                _pattern(
                    "password_with_space",
                    r"(?i)(?:пароль|passw(?:or)?d|passwd|pwd)\s+"
                    r"(?:от\s+\S+\s+)?[A-Za-zА-Яа-яЁё0-9!@#$%^&*_\-]{4,}",
                    0.45,
                ),
            ],
            context=SECRET_CONTEXT,
            validator=looks_like_password,
        ),
        SmartPatternRecognizer(
            supported_entity="API_KEY",
            supported_language=language,
            name="api_key_recognizer",
            patterns=[
                _pattern(
                    "api_key_assignment",
                    r"(?i)(?:api[\s_\-]?key|apikey|access[\s_\-]?key|secret[\s_\-]?key|"
                    r"client[\s_\-]?secret|auth[\s_\-]?token|bearer)\s*[:=]\s*"
                    r"['\"]?[A-Za-z0-9_\-.]{16,}['\"]?",
                    0.8,
                ),
                _pattern("aws_access_key", r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])", 0.95),
                _pattern("github_token", r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,255}", 0.95),
                _pattern("gitlab_token", r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_\-]{20,}", 0.95),
                _pattern("slack_token", r"(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z\-]{10,}", 0.9),
                _pattern("google_api_key", r"(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9])", 0.9),
                _pattern("telegram_bot_token", r"(?<!\d)\d{8,10}:[A-Za-z0-9_\-]{35}(?!\w)", 0.9),
                _pattern(
                    "jwt",
                    r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
                    r"\.[A-Za-z0-9_\-]{8,}",
                    0.9,
                ),
            ],
            context=SECRET_CONTEXT,
        ),
        SmartPatternRecognizer(
            supported_entity="PRIVATE_KEY",
            supported_language=language,
            name="private_key_recognizer",
            patterns=[
                _pattern("private_key_block", r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----", 0.95)
            ],
            context=("private key", "приватный ключ", "ключ"),
        ),
    ]


def build_recognizers(languages: Sequence[str]) -> list[SmartPatternRecognizer]:
    """Все дополнительные распознаватели для указанных языков."""
    recognizers: list[SmartPatternRecognizer] = []
    for language in languages:
        recognizers.extend(build_ru_recognizers(language))
        recognizers.extend(build_phone_recognizers(language))
        recognizers.append(build_email_recognizer(language))
        recognizers.append(build_card_recognizer(language))
        recognizers.extend(build_secret_recognizers(language))
    recognizers.extend(build_intl_recognizers(languages))
    return recognizers


# ── нормализация текста, полученного с картинки ──────────────────────────

_DASHES = frozenset("\u00a0\u2013\u2014\u2212")
_DASH_MAP = str.maketrans({"\u00a0": " ", "\u2013": "-", "\u2014": "-", "\u2212": "-"})
_TOKEN_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9_]+")


def normalize_ocr_text(text: str) -> str:
    """Исправляет типичные OCR-ошибки в числовых токенах без сдвига позиций."""
    if not text:
        return text

    chars = list(text.translate(_DASH_MAP))
    for match in _TOKEN_RE.finditer("".join(chars)):
        token = match.group()
        fixed = normalise_token(token)
        if fixed != token:
            chars[match.start():match.end()] = fixed

    return "".join(chars)


# ── разрешение пересечений ───────────────────────────────────────────────

def resolve_overlaps(results: Sequence[RecognizerResult]) -> list[RecognizerResult]:
    """Оставляет по одному типу на пересекающиеся фрагменты.

    Побеждает более приоритетный тип (см. ``ENTITY_PRIORITY``), при равном
    приоритете — более уверенный результат.
    """
    if not results:
        return []

    fallback = len(ENTITY_PRIORITY) + 1
    ranked = sorted(
        results,
        key=lambda item: (
            _PRIORITY_INDEX.get(item.entity_type, fallback),
            -item.score,
            item.start,
            item.end,
        ),
    )

    accepted: list[RecognizerResult] = []
    for candidate in ranked:
        if any(
            not (candidate.end <= chosen.start or candidate.start >= chosen.end)
            for chosen in accepted
        ):
            continue
        accepted.append(candidate)

    return sorted(accepted, key=lambda item: (item.start, item.end, item.entity_type))

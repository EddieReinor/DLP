"""Правила для иностранных идентификаторов.

Каждое правило проверяет контрольную сумму или букву либо требует явную метку.
"""

from __future__ import annotations

import logging
import re
from typing import Optional

from dlp_core.recognizer_base import (
    SmartPatternRecognizer,
    digits_only,
    make_pattern,
    normalise_token,
)

LOGGER = logging.getLogger("DLPDetection")

_TOKEN_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9]+")

# ── слова-подсказки ──────────────────────────────────────────────────────

SSN_CONTEXT = ("ssn", "social security", "social security number", "социал")
ITIN_CONTEXT = ("itin", "individual taxpayer", "taxpayer identification")
EIN_CONTEXT = ("ein", "employer identification", "tax id", "taxpayer id")
ROUTING_CONTEXT = ("routing", "aba", "routing number", "bank routing", "ach")
PASSPORT_CONTEXT = (
    "passport", "passeport", "paspoort", "passaporte", "reisedokument", "travel document",
)
NAME_CONTEXT = ("surname", "given name", "given names", "name", "nom", "prénom", "prenom")
DL_CONTEXT = ("driver license", "driver's license", "drivers license", "driving licence", "dl")
NHS_CONTEXT = ("nhs", "national health", "nhs number")
NINO_CONTEXT = ("national insurance", "nino", "ni number", "insurance number")
SWIFT_CONTEXT = ("swift", "bic", "swift code", "bank identifier", "correspondent")
TAX_DE_CONTEXT = ("steuer", "steuer-id", "steuernummer", "identifikationsnummer", "tax id")
INSEE_CONTEXT = ("insee", "sécurité sociale", "securite sociale", "nir", "social security number")
DNI_CONTEXT = ("dni", "nie", "documento nacional", "número de identidad", "nif")
CF_CONTEXT = ("codice fiscale", "fiscal code", "cf")
PESEL_CONTEXT = ("pesel", "numer identyfikacyjny")
BSN_CONTEXT = ("bsn", "burgerservicenummer", "persoonlijk")
SE_CONTEXT = ("personnummer", "samordningsnummer", "person id")
CA_SIN_CONTEXT = ("sin", "social insurance number", "nas")
AU_TFN_CONTEXT = ("tfn", "tax file number")


# ── контрольные суммы и проверки ─────────────────────────────────────────

def is_valid_us_ssn(digits: str) -> bool:
    """SSN: 9 цифр, область 001–899 кроме 666, группа и серия не нулевые."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    area, group, serial = int(digits[:3]), int(digits[3:5]), int(digits[5:])
    if area == 0 or area == 666 or area >= 900:
        return False
    return group != 0 and serial != 0


def is_valid_us_itin(digits: str) -> bool:
    """ITIN: начинается с 9, группа 70–88, 90–92 или 94–99."""
    if len(digits) != 9 or not digits.isdigit() or digits[0] != "9":
        return False
    group = int(digits[3:5])
    return 70 <= group <= 88 or 90 <= group <= 92 or 94 <= group <= 99


_US_EIN_PREFIXES = frozenset(
    {
        "01", "02", "03", "04", "05", "06", "10", "11", "12", "13", "14", "15", "16",
        "20", "21", "22", "23", "24", "25", "26", "27", "30", "31", "32", "33", "34",
        "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47",
        "48", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61",
        "62", "63", "64", "65", "66", "67", "68", "71", "72", "73", "74", "75", "76",
        "77", "80", "81", "82", "83", "84", "85", "86", "87", "88", "90", "91", "92",
        "93", "94", "95",
    }
)


def is_valid_us_ein(digits: str) -> bool:
    """EIN: 9 цифр, первые две — допустимый код налоговой службы."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    return digits[:2] in _US_EIN_PREFIXES


def is_valid_aba_routing(digits: str) -> bool:
    """Американский routing number: контрольная сумма ABA."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    first, second, third, fourth, fifth, sixth, seventh, eighth, ninth = (
        int(char) for char in digits
    )
    checksum = (
        3 * (first + fourth + seventh)
        + 7 * (second + fifth + eighth)
        + (third + sixth + ninth)
    )
    return checksum % 10 == 0


def is_valid_uk_nhs(digits: str) -> bool:
    """NHS number: 10 цифр, контрольное число по модулю 11."""
    if len(digits) != 10 or not digits.isdigit():
        return False
    weights = (10, 9, 8, 7, 6, 5, 4, 3, 2)
    total = sum(int(digit) * weight for digit, weight in zip(digits[:9], weights))
    check = 11 - (total % 11)
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == int(digits[9])


def is_valid_uk_nino(value: str) -> bool:
    """National Insurance Number: две буквы, 6 цифр и буква A–D."""
    cleaned = re.sub(r"\s", "", value).upper()
    match = re.fullmatch(r"([A-Z]{2})(\d{6})([A-D])", cleaned)
    if not match:
        return False
    prefix = match.group(1)
    if prefix[0] in "DFIQUV" or prefix[1] in "DFIOQUV":
        return False
    if prefix in {"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}:
        return False
    return True


def is_valid_de_tax_id(digits: str) -> bool:
    """Немецкий налоговый номер (Steuer-ID): 11 цифр, ISO 7064 MOD 11,10."""
    if len(digits) != 11 or not digits.isdigit():
        return False
    product = 10
    for digit in (int(char) for char in digits[:10]):
        total = (digit + product) % 10
        if total == 0:
            total = 10
        product = (2 * total) % 11
    check = 11 - product
    if check == 10:
        check = 0
    return check == int(digits[10])


def is_valid_fr_insee(digits: str) -> bool:
    """Французский INSEE/NIR: 15 цифр, ключ = 97 − (число mod 97)."""
    if len(digits) != 15 or not digits.isdigit():
        return False
    key = 97 - (int(digits[:13]) % 97)
    return key == int(digits[13:])


_ES_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def is_valid_es_dni(value: str) -> bool:
    """Испанский DNI/NIF: 8 цифр и контрольная буква."""
    cleaned = re.sub(r"[\s\-]", "", value).upper()
    match = re.fullmatch(r"(\d{8})([A-Z])", cleaned)
    if not match:
        return False
    return _ES_LETTERS[int(match.group(1)) % 23] == match.group(2)


def is_valid_es_nie(value: str) -> bool:
    """Испанский NIE: X/Y/Z, 7 цифр и контрольная буква."""
    cleaned = re.sub(r"[\s\-]", "", value).upper()
    match = re.fullmatch(r"([XYZ])(\d{7})([A-Z])", cleaned)
    if not match:
        return False
    number = str("XYZ".index(match.group(1))) + match.group(2)
    return _ES_LETTERS[int(number) % 23] == match.group(3)


_CF_ODD = {
    "0": 1, "1": 0, "2": 5, "3": 7, "4": 9, "5": 13, "6": 15, "7": 17, "8": 19, "9": 21,
    "A": 1, "B": 0, "C": 5, "D": 7, "E": 9, "F": 13, "G": 15, "H": 17, "I": 19, "J": 21,
    "K": 2, "L": 4, "M": 18, "N": 20, "O": 11, "P": 3, "Q": 6, "R": 8, "S": 12, "T": 14,
    "U": 16, "V": 10, "W": 22, "X": 25, "Y": 24, "Z": 23,
}
_CF_EVEN = {str(digit): digit for digit in range(10)}
_CF_EVEN.update({chr(65 + index): index for index in range(26)})


def is_valid_it_codice_fiscale(value: str) -> bool:
    """Итальянский codice fiscale: 16 знаков с контрольной буквой."""
    code = re.sub(r"\s", "", value).upper()
    if not re.fullmatch(r"[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z]", code):
        return False
    total = 0
    for index, char in enumerate(code[:15]):
        total += (_CF_ODD if index % 2 == 0 else _CF_EVEN)[char]
    return chr(65 + total % 26) == code[15]


def is_valid_pl_pesel(digits: str) -> bool:
    """Польский PESEL: 11 цифр, контрольная сумма по весам."""
    if len(digits) != 11 or not digits.isdigit():
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    total = sum(int(digit) * weight for digit, weight in zip(digits[:10], weights))
    return (10 - total % 10) % 10 == int(digits[10])


def is_valid_nl_bsn(digits: str) -> bool:
    """Голландский BSN: 9 цифр, проверка «11-test»."""
    if len(digits) != 9 or not digits.isdigit():
        return False
    total = sum(int(digit) * (9 - index) for index, digit in enumerate(digits[:8]))
    return (total - int(digits[8])) % 11 == 0


def is_valid_se_personnummer(value: str) -> bool:
    """Шведский personnummer: 10 или 12 цифр, дата и Луна."""
    digits = re.sub(r"\D", "", value)
    if len(digits) == 12:
        digits = digits[2:]
    if len(digits) != 10:
        return False
    month, day = int(digits[2:4]), int(digits[4:6])
    if not 1 <= month <= 12 or not 1 <= day <= 31:
        return False
    return _luhn(digits)


def is_valid_ca_sin(digits: str) -> bool:
    """Канадский SIN: 9 цифр по алгоритму Луна."""
    return len(digits) == 9 and digits.isdigit() and _luhn(digits)


def is_valid_au_tfn(digits: str) -> bool:
    """Австралийский TFN: 8–9 цифр с контрольной суммой."""
    if not digits.isdigit():
        return False
    if len(digits) == 9:
        weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    elif len(digits) == 8:
        weights = (1, 4, 3, 7, 5, 8, 6, 9)
    else:
        return False
    return sum(int(digit) * weight for digit, weight in zip(digits, weights)) % 11 == 0


def _luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _last_token(span: str) -> str:
    tokens = _TOKEN_RE.findall(span)
    return tokens[-1] if tokens else ""


def is_valid_foreign_passport(span: str) -> bool:
    """Проверяет номер иностранного паспорта: 8–10 знаков."""
    raw = re.sub(r"[^\w$]", "", span.replace("$", "5"))
    token = normalise_token(raw).replace("-", "")
    if not 8 <= len(token) <= 10:
        return False
    digits = sum(1 for char in token if char.isdigit())
    if digits >= 7:
        return True
    return bool(re.fullmatch(r"[A-Za-z]\d{7,9}", token))


_NAME_STOPWORDS = frozenset(
    {
        "passport", "passeport", "paspoort", "passaporte", "nationality", "surname",
        "given", "names", "name", "date", "birth", "sex", "place", "expiry", "expires",
        "issue", "issued", "type", "code", "authority", "citizen", "number", "card",
    }
)


def is_valid_foreign_name(span: str) -> bool:
    """Имя в паспорте: латиница, минимум два символа, без цифр."""
    token = _last_token(span)
    if not token or any(char.isdigit() for char in token):
        return False
    if token.lower() in _NAME_STOPWORDS:
        return False
    return 2 <= len(token) <= 20 and bool(re.fullmatch(r"[A-Za-z'\-]+", token))


def is_valid_swift(span: str) -> bool:
    token = _last_token(span).upper()
    if len(token) not in (8, 11):
        return False
    if not re.fullmatch(r"[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?", token):
        return False
    return token[4:6].isalpha()


def is_valid_us_dl(span: str) -> bool:
    token = normalise_token(_last_token(span))
    if not 5 <= len(token) <= 13:
        return False
    digits = sum(char.isdigit() for char in token)
    return digits >= 3 and bool(re.fullmatch(r"[A-Za-z0-9\-]+", token))


# ── распознаватели ───────────────────────────────────────────────────────

def _validated(
    entity: str,
    language: str,
    name: str,
    patterns,
    context,
    validator,
    **kwargs,
) -> SmartPatternRecognizer:
    return SmartPatternRecognizer(
        supported_entity=entity,
        supported_language=language,
        name=name,
        patterns=list(patterns),
        context=context,
        validator=validator,
        **kwargs,
    )


def build_us_recognizers(language: str) -> list[SmartPatternRecognizer]:
    return [
        _validated(
            "US_SSN", language, "us_ssn_dashed",
            [
                make_pattern("ssn_dashed", r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)", 0.85),
                make_pattern("ssn_spaced", r"(?<!\d)\d{3}[ \t]\d{2}[ \t]\d{4}(?!\d)", 0.45),
            ],
            SSN_CONTEXT,
            lambda value: is_valid_us_ssn(digits_only(value)),
            drop_invalid=True,
        ),
        _validated(
            "US_SSN", language, "us_ssn_plain",
            [make_pattern("ssn_plain", r"(?<!\d)\d{9}(?!\d)", 0.35)],
            SSN_CONTEXT,
            lambda value: is_valid_us_ssn(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "US_ITIN", language, "us_itin_dashed",
            [
                make_pattern("itin_dashed", r"(?<!\d)9\d{2}-\d{2}-\d{4}(?!\d)", 0.8),
            ],
            ITIN_CONTEXT,
            lambda value: is_valid_us_itin(digits_only(value)),
            drop_invalid=True,
        ),
        _validated(
            "US_ITIN", language, "us_itin_plain",
            [make_pattern("itin_plain", r"(?<!\d)9\d{2}[ \t]?\d{2}[ \t]?\d{4}(?!\d)", 0.35)],
            ITIN_CONTEXT,
            lambda value: is_valid_us_itin(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "US_EIN", language, "us_ein_dashed",
            [make_pattern("ein", r"(?<!\d)\d{2}-\d{7}(?!\d)", 0.8)],
            EIN_CONTEXT,
            lambda value: is_valid_us_ein(digits_only(value)),
            drop_invalid=True,
        ),
        _validated(
            "US_EIN", language, "us_ein_plain",
            [make_pattern("ein_plain", r"(?<!\d)\d{9}(?!\d)", 0.3)],
            EIN_CONTEXT,
            lambda value: is_valid_us_ein(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "US_BANK_ROUTING", language, "us_bank_routing",
            [make_pattern("routing", r"(?<!\d)\d{9}(?!\d)", 0.45)],
            ROUTING_CONTEXT,
            lambda value: is_valid_aba_routing(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "US_DRIVER_LICENSE", language, "us_driver_license",
            [
                make_pattern(
                    "driver_license",
                    r"(?i)(?:driver'?s?\s+licen[cs]e|driving\s+licen[cs]e|dl)\b"
                    r"[^\n]{0,25}?(?:no\.?|number|#)?\s*[:\-]?\s*\K([A-Za-z0-9\-]{5,13})",
                    0.75,
                )
            ],
            DL_CONTEXT,
            is_valid_us_dl,
            drop_invalid=True,
        ),
    ]


def build_eu_recognizers(language: str) -> list[SmartPatternRecognizer]:
    return [
        _validated(
            "UK_NHS", language, "uk_nhs",
            [
                make_pattern("nhs", r"(?<!\d)\d{3}[ \t]?\d{3}[ \t]?\d{4}(?!\d)", 0.45),
                make_pattern("nhs_plain", r"(?<!\d)\d{10}(?!\d)", 0.35),
            ],
            NHS_CONTEXT,
            lambda value: is_valid_uk_nhs(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "UK_NINO", language, "uk_nino",
            [
                make_pattern(
                    "nino",
                    r"(?<![A-Za-z])[A-Za-z]{2}[ \t]?\d{2}[ \t]?\d{2}[ \t]?\d{2}[ \t]?[A-Da-d](?![A-Za-z])",
                    0.8,
                )
            ],
            NINO_CONTEXT,
            is_valid_uk_nino,
            drop_invalid=True,
        ),
        _validated(
            "DE_TAX_ID", language, "de_tax_id",
            [make_pattern("de_tax", r"(?<!\d)\d{11}(?!\d)", 0.4)],
            TAX_DE_CONTEXT,
            lambda value: is_valid_de_tax_id(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "FR_INSEE", language, "fr_insee",
            [
                make_pattern(
                    "insee",
                    r"(?<!\d)[12][ \t]?\d{2}[ \t]?\d{2}[ \t]?\d{2}[ \t]?\d{3}"
                    r"[ \t]?\d{3}[ \t]?\d{2}(?!\d)",
                    0.5,
                )
            ],
            INSEE_CONTEXT,
            lambda value: is_valid_fr_insee(digits_only(value)),
            drop_invalid=True,
        ),
        _validated(
            "ES_DNI", language, "es_dni",
            [
                make_pattern("dni", r"(?<!\d)\d{8}[ \t\-]?[A-Za-z](?![A-Za-z])", 0.6),
                make_pattern("nif", r"(?<!\d)\d{8}[ \t\-]?[A-Za-z](?![A-Za-z])", 0.5),
            ],
            DNI_CONTEXT,
            is_valid_es_dni,
            drop_invalid=True,
        ),
        _validated(
            "ES_NIE", language, "es_nie",
            [
                make_pattern("nie", r"(?<![A-Za-z0-9])[XYZxyz][ \t\-]?\d{7}[ \t\-]?[A-Za-z](?![A-Za-z])", 0.7)
            ],
            DNI_CONTEXT,
            is_valid_es_nie,
            drop_invalid=True,
        ),
        _validated(
            "IT_CODICE_FISCALE", language, "it_codice_fiscale",
            [
                make_pattern(
                    "codice_fiscale",
                    r"(?<![A-Za-z0-9])[A-Za-z]{6}\d{2}[A-EHLMPRSTa-ehlmprst]\d{2}"
                    r"[A-Za-z]\d{3}[A-Za-z](?![A-Za-z0-9])",
                    0.7,
                )
            ],
            CF_CONTEXT,
            is_valid_it_codice_fiscale,
            drop_invalid=True,
        ),
        _validated(
            "PL_PESEL", language, "pl_pesel",
            [make_pattern("pesel", r"(?<!\d)\d{11}(?!\d)", 0.4)],
            PESEL_CONTEXT,
            lambda value: is_valid_pl_pesel(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "NL_BSN", language, "nl_bsn",
            [make_pattern("bsn", r"(?<!\d)\d{9}(?!\d)", 0.4)],
            BSN_CONTEXT,
            lambda value: is_valid_nl_bsn(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "SE_PERSONNUMMER", language, "se_personnummer",
            [
                make_pattern(
                    "personnummer",
                    r"(?<!\d)(?:\d{2})?\d{6}[ \t\-+]?\d{4}(?!\d)",
                    0.5,
                )
            ],
            SE_CONTEXT,
            lambda value: is_valid_se_personnummer(value),
            drop_invalid=True,
        ),
    ]


def build_common_recognizers(language: str) -> list[SmartPatternRecognizer]:
    return [
        _validated(
            "FOREIGN_PASSPORT", language, "foreign_passport",
            [
                make_pattern(
                    "passport_labeled",
                    r"(?i)(?:passport|passeport|paspoort|passaporte|travel\s+document)"
                    r"[^\n]{0,30}?(?:no\.?|number|№|#)\s*[:\-]?\s*\K([A-Za-z0-9]{6,12})",
                    0.85,
                ),
                make_pattern(
                    "passport_card_labeled",
                    r"(?i)passport\s+card[^\n]{0,20}?(?:no\.?|number|№|#)\s*[:\-]?\s*\K([A-Za-z0-9]{6,12})",
                    0.85,
                ),
                # OCR может исказить метку Passport.
                make_pattern(
                    "passport_fuzzy",
                    r"(?i)pass[a-z0-9>]{0,4}ort\b.{0,120}?\K(?<!\d)(\d{8,10}|[A-Za-z]\d{7,9})(?!\d)",
                    0.7,
                ),
                # Допускаем сильно искажённую метку Passport.
                make_pattern(
                    "passport_noisy",
                    r"(?i)pass[a-z0-9>]{0,4}ort\b.{0,120}?\K(?<![\w$])([\w$]{8,14})(?![\w$])",
                    0.6,
                ),
            ],
            PASSPORT_CONTEXT,
            is_valid_foreign_passport,
            drop_invalid=True,
        ),
        _validated(
            "PASSPORT_MRZ", language, "passport_mrz",
            [
                make_pattern("mrz_line", r"(?<![A-Z0-9<])P<[A-Z]{3}[A-Z0-9<]{10,40}", 0.95),
                make_pattern(
                    "mrz_line_two",
                    r"(?<![A-Z0-9<])[A-Z0-9<]{9}\d[A-Z]{3}\d{6}\d[A-Z<]\d{6}\d[A-Z0-9<]{5,20}",
                    0.9,
                ),
            ],
            (),
            None,
        ),
        _validated(
            "FOREIGN_NAME", language, "foreign_name",
            [
                make_pattern(
                    "name_labeled",
                    r"(?i)(?:surname|given\s+names?|nom|pr[eé]noms?)\s*[:\-]?\s*"
                    r"\K([A-Za-z][A-Za-z'\-]{1,20}(?:\s+[A-Za-z][A-Za-z'\-]{1,20}){0,3})",
                    0.7,
                )
            ],
            NAME_CONTEXT,
            is_valid_foreign_name,
            drop_invalid=True,
        ),
        _validated(
            "SWIFT_BIC", language, "swift_bic",
            [
                make_pattern(
                    "bic",
                    r"(?<![A-Za-z0-9])[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?(?![A-Za-z0-9])",
                    0.45,
                )
            ],
            SWIFT_CONTEXT,
            is_valid_swift,
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "CA_SIN", language, "ca_sin",
            [make_pattern("sin", r"(?<!\d)\d{3}[ \t\-]?\d{3}[ \t\-]?\d{3}(?!\d)", 0.4)],
            CA_SIN_CONTEXT,
            lambda value: is_valid_ca_sin(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
        _validated(
            "AU_TFN", language, "au_tfn",
            [make_pattern("tfn", r"(?<!\d)\d{3}[ \t]?\d{3}[ \t]?\d{2,3}(?!\d)", 0.35)],
            AU_TFN_CONTEXT,
            lambda value: is_valid_au_tfn(digits_only(value)),
            require_context=True,
            drop_invalid=True,
        ),
    ]


def build_intl_recognizers(languages) -> list[SmartPatternRecognizer]:
    recognizers: list[SmartPatternRecognizer] = []
    for language in languages:
        recognizers.extend(build_us_recognizers(language))
        recognizers.extend(build_eu_recognizers(language))
        recognizers.extend(build_common_recognizers(language))
    return recognizers


def foreign_entity_names() -> list[str]:
    """Список типов, которые добавляет этот модуль — для политик и подсказок."""
    return [
        "US_SSN", "US_ITIN", "US_EIN", "US_BANK_ROUTING", "US_DRIVER_LICENSE",
        "FOREIGN_PASSPORT", "PASSPORT_MRZ", "FOREIGN_NAME",
        "UK_NHS", "UK_NINO", "SWIFT_BIC",
        "DE_TAX_ID", "FR_INSEE", "ES_DNI", "ES_NIE", "IT_CODICE_FISCALE",
        "PL_PESEL", "NL_BSN", "SE_PERSONNUMMER", "CA_SIN", "AU_TFN",
    ]


#: Как маскировать иностранные номера: закрываем «хвост», оставляя формат.
FOREIGN_OPERATORS: dict[str, dict] = {
    "US_SSN": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "US_ITIN": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "US_EIN": {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": True},
    "US_BANK_ROUTING": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "US_DRIVER_LICENSE": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "FOREIGN_PASSPORT": {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": True},
    "PASSPORT_MRZ": {"type": "replace", "new_value": "<MRZ>"},
    "FOREIGN_NAME": {"type": "replace", "new_value": "<NAME>"},
    "UK_NHS": {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": True},
    "UK_NINO": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "SWIFT_BIC": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "DE_TAX_ID": {"type": "mask", "masking_char": "*", "chars_to_mask": 7, "from_end": True},
    "FR_INSEE": {"type": "mask", "masking_char": "*", "chars_to_mask": 8, "from_end": True},
    "ES_DNI": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "ES_NIE": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "IT_CODICE_FISCALE": {"type": "mask", "masking_char": "*", "chars_to_mask": 8, "from_end": True},
    "PL_PESEL": {"type": "mask", "masking_char": "*", "chars_to_mask": 7, "from_end": True},
    "NL_BSN": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "SE_PERSONNUMMER": {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": True},
    "CA_SIN": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
    "AU_TFN": {"type": "mask", "masking_char": "*", "chars_to_mask": 5, "from_end": True},
}

#: Что делать при находке: удостоверения личности блокируем, имена маскируем.
FOREIGN_ACTIONS: dict[str, str] = {
    "US_SSN": "block",
    "US_ITIN": "block",
    "US_EIN": "block",
    "US_BANK_ROUTING": "block",
    "US_DRIVER_LICENSE": "block",
    "FOREIGN_PASSPORT": "block",
    "PASSPORT_MRZ": "block",
    "FOREIGN_NAME": "mask",
    "UK_NHS": "block",
    "UK_NINO": "block",
    "SWIFT_BIC": "mask",
    "DE_TAX_ID": "block",
    "FR_INSEE": "block",
    "ES_DNI": "block",
    "ES_NIE": "block",
    "IT_CODICE_FISCALE": "block",
    "PL_PESEL": "block",
    "NL_BSN": "block",
    "SE_PERSONNUMMER": "block",
    "CA_SIN": "block",
    "AU_TFN": "block",
}


def foreign_policy_defaults() -> dict[str, dict]:
    """Готовые значения политики для иностранных типов."""
    return {
        "operators": dict(FOREIGN_OPERATORS),
        "policy_rules": {entity: 0 for entity in FOREIGN_ACTIONS},
        "policy_actions": dict(FOREIGN_ACTIONS),
    }

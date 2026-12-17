"""Самопроверка правил распознавания конфиденциальных данных.


Каждый кейс — текст, типы данных, которые должны найтись, и типы, которых быть
не должно. Номера в тестах генерируются с корректными контрольными суммами,
поэтому проверяются и шаблоны, и валидация (ИНН, СНИЛС, ОГРН, ОГРНИП, Луна).

Код возврата: 0 — всё найдено верно, 1 — есть промахи или ложные срабатывания.
"""

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
APP = os.path.join(PROJECT, "DLP_VS")
sys.path.insert(0, APP)
os.chdir(PROJECT)


# ── генераторы валидных номеров ──────────────────────────────────────────

def inn10_check(digits9: str) -> str:
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    total = sum(int(ch) * w for ch, w in zip(digits9, weights))
    return str(total % 11 % 10)


def inn12_check(digits11: str) -> str:
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c11 = sum(int(ch) * w for ch, w in zip(digits11[:10], w11)) % 11 % 10
    c12 = sum(int(ch) * w for ch, w in zip(digits11, w12)) % 11 % 10
    return f"{digits11}{c11}{c12}"


def snils_check(digits9: str) -> str:
    total = sum(int(ch) * (9 - i) for i, ch in enumerate(digits9))
    if total < 100:
        check = total
    elif total in (100, 101):
        check = 0
    else:
        check = total % 101
        if check == 100:
            check = 0
    return f"{digits9}{check:02d}"


def ogrn_check(digits12: str) -> str:
    return str(int(digits12) % 11 % 10)


def ogrnip_check(digits14: str) -> str:
    return str(int(digits14) % 13 % 10)


def luhn_check(digits: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        value = int(ch)
        if i % 2 == 0:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return str((10 - total % 10) % 10)


INN10 = "7707083893"
INN12 = inn12_check("500100732259")[:12]
SNILS = snils_check("112233445")
OGRN = "102770013219" + ogrn_check("102770013219")
OGRNIP = "30450011600010" + ogrnip_check("30450011600010")
CARD = "427638001234567" + luhn_check("427638001234567")
CARD2 = "555555555555444" + luhn_check("555555555555444")
INVALID_INN = "7712345678"
INN10_HOMOGLYPH = "77О7083893"   # «О» вместо «0» — типичная ошибка OCR

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

# ── кейсы: (имя, текст, ожидаемые типы, запрещённые типы) ─────────────────

CASES = [
    # паспорт РФ
    ("паспорт 4510 123456", "Паспорт 4510 123456 выдан ОВД района", {"RU_PASSPORT"}, set()),
    ("паспорт «серия №»", "серия 45 10 № 123456, кем выдан", {"RU_PASSPORT"}, set()),
    ("паспорт через дефис", "паспорт: 4510-123456", {"RU_PASSPORT"}, set()),
    ("паспорт серия с пробелом", "паспорт 45 10 123456", {"RU_PASSPORT"}, set()),
    ("просто 10 цифр", "4510 123456", set(), {"RU_PASSPORT"}),

    # ИНН
    ("ИНН-10 с меткой", f"ИНН {INN10}", {"RU_INN"}, set()),
    ("ИНН-12 с меткой", f"ИНН {INN12}", {"RU_INN"}, set()),
    ("ИНН без метки", INN10, {"RU_INN"}, set()),
    ("ИНН с пробелами", f"ИНН {INN10[:4]} {INN10[4:7]} {INN10[7:]}", {"RU_INN"}, set()),
    ("ИНН двоеточие", f"ИНН: {INN10}", {"RU_INN"}, set()),
    ("ИНН с неверной суммой", INVALID_INN, set(), {"RU_INN"}),
    ("ИНН с неверной суммой, но с меткой", f"ИНН {INVALID_INN}", {"RU_INN"}, set()),

    # СНИЛС
    ("СНИЛС", f"СНИЛС {SNILS[:3]}-{SNILS[3:6]}-{SNILS[6:9]} {SNILS[9:]}", {"RU_SNILS"}, set()),
    ("СНИЛС слитно", f"СНИЛС {SNILS}", {"RU_SNILS"}, set()),
    ("СНИЛС с пробелами", f"СНИЛС {SNILS[:3]} {SNILS[3:6]} {SNILS[6:9]} {SNILS[9:]}", {"RU_SNILS"}, set()),

    # регистрационные номера и реквизиты
    ("ОГРН", f"ОГРН {OGRN}", {"RU_OGRN"}, set()),
    ("ОГРНИП", f"ОГРНИП {OGRNIP}", {"RU_OGRNIP"}, set()),
    ("КПП", "КПП 773601001, ИНН организации", {"RU_KPP"}, set()),
    ("БИК", "БИК 044525225", {"RU_BIK"}, set()),
    ("р/с", "р/с 40702810900000000001 в ПАО Сбербанк", {"RU_ACCOUNT"}, set()),
    ("ОГРН без метки", "штрихкод 1234567890128", set(), {"RU_OGRN", "CREDIT_CARD"}),
    ("короткий счёт", "счет 12345 закрыт", set(), {"RU_ACCOUNT"}),

    # телефоны
    ("телефон +7", "Телефон: +7 999 123-45-67", {"RU_PHONE_NUMBER"}, set()),
    ("телефон 8 (…)", "тел. 8 (999) 123-45-67", {"RU_PHONE_NUMBER"}, set()),
    ("телефон с дефисами", "+7-999-123-45-67", {"RU_PHONE_NUMBER"}, set()),
    ("телефон без кода", "мобильный 999 123-45-67", {"RU_PHONE_NUMBER"}, set()),
    ("телефон 8-800", "горячая линия 8 800 555 35 35", {"RU_PHONE_NUMBER"}, set()),
    ("международный телефон", "офис: +44 20 7946 0958", {"PHONE_NUMBER"}, set()),
    ("восемь цифр", "номер 12345678", set(), {"RU_PHONE_NUMBER"}),

    # e-mail
    ("e-mail", "Почта: ivanov.petr@example.com", {"EMAIL_ADDRESS"}, set()),
    ("e-mail mail.ru", "ivanov@mail.ru", {"EMAIL_ADDRESS"}, set()),
    ("e-mail внутренний домен", "ivanov@company.local", {"EMAIL_ADDRESS"}, set()),
    ("OCR: домен кириллицей", "Почта: ivanov.petr@example.сот", {"EMAIL_ADDRESS"}, set()),
    ("OCR: «\\» в домене", "Почта: ivanov.petr@examp\\e.com", {"EMAIL_ADDRESS"}, set()),
    ("e-mail на кириллице", "слово@пример.рф", {"EMAIL_ADDRESS"}, set()),

    # карты
    ("карта с пробелами", f"карта {CARD[:4]} {CARD[4:8]} {CARD[8:12]} {CARD[12:]}", {"CREDIT_CARD"}, set()),
    ("карта слитно", f"карта {CARD2}", {"CREDIT_CARD"}, set()),

    # пароли
    ("пароль с двоеточием", "Пароль: Qwerty12345!", {"PASSWORD"}, set()),
    ("пароль от почты", "пароль от почты secret123", {"PASSWORD"}, set()),
    ("pwd=", "pwd=Secr3t!", {"PASSWORD"}, set()),
    ("password:", "password: hunter2", {"PASSWORD"}, set()),

    # ключи и токены
    ("API-KEY в конфиге", 'API-KEY: "abcdef1234567890abcdef1234567890"', {"API_KEY"}, set()),
    ("ключ AWS", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE", {"API_KEY"}, set()),
    ("токен GitHub", "ghp_1234567890abcdefghijklmnopqrstuvwx", {"API_KEY"}, set()),
    ("JWT", f"Authorization: Bearer {JWT}", {"API_KEY"}, set()),
    ("приватный ключ", "-----BEGIN RSA PRIVATE KEY-----", {"PRIVATE_KEY"}, set()),

    # ФИО
    ("ФИО заказчика", "Заказчик: Иванов Пётр Сергеевич", {"RU_FIO"}, set()),
    ("ФИО по метке", "ФИО: Петрова Анна Викторовна", {"RU_FIO"}, set()),

    # ошибки распознавания с картинки
    ("OCR: «О» вместо нуля", f"ИНН {INN10_HOMOGLYPH}", {"RU_INN"}, set()),
    ("OCR: перенос строки", f"ИНН {INN10[:5]}\n{INN10[5:]}", {"RU_INN"}, set()),

    # похожие на данные, но не данные
    ("номер заказа", "Заказ № 1234567890 от 12.05.2024", set(), {"RU_INN", "RU_PASSPORT"}),
    ("артикул", "Артикул 7712345678", set(), {"RU_INN"}),
    ("накладная", "Накладная 4510/123456", set(), {"RU_PASSPORT"}),
    ("дата", "Дата 12.05.2024, время 14:30", set(), {"RU_PASSPORT", "RU_INN"}),
    ("сумма", "Сумма 4510 руб. 00 коп.", set(), {"RU_PASSPORT", "RU_INN"}),
    ("код без метки", "Код 4510 123456", set(), {"RU_PASSPORT"}),
    ("случайные цифры", "1234567890123", set(), {"RU_OGRN"}),
    ("версия сборки", "Версия 1.2.3, сборка 1234567890abcd", set(), {"RU_INN", "API_KEY"}),
    ("паспортный стол", "Паспортный стол работает с 9 до 18", set(), {"RU_PASSPORT"}),
    ("данных нет", "ИНН не указан, СНИЛС отсутствует", set(), {"RU_INN", "RU_SNILS"}),
    ("собака без адреса", "Напишите на @ или в чат поддержки", set(), {"EMAIL_ADDRESS"}),
    ("обычный текст", "Служебная записка. Отдел кадров. Всё в порядке.", set(), set()),

    # иностранные идентификаторы
    ("US SSN", "SSN: 123-45-6789", {"US_SSN"}, set()),
    ("US ITIN", "ITIN 912-78-1234", {"US_ITIN"}, set()),
    ("US EIN", "EIN 12-3456789", {"US_EIN"}, set()),
    ("US routing number", "Routing number 021000021", {"US_BANK_ROUTING"}, set()),
    ("US driver license", "Driver License No: D1234567", {"US_DRIVER_LICENSE"}, set()),
    ("паспорт Великобритании", "Passport No: 999237144", {"FOREIGN_PASSPORT"}, set()),
    ("паспортная карта США", "Passport Card no. C03005988", {"FOREIGN_PASSPORT"}, set()),
    ("MRZ паспорта", "P<GBRTEST<<ANGELA<ZOE<<<<<<<<<<<<<<<<", {"PASSPORT_MRZ"}, set()),
    ("британский NHS", "NHS number 943 476 5919", {"UK_NHS"}, set()),
    ("британский NINO", "National Insurance Number AB123456C", {"UK_NINO"}, set()),
    ("IBAN", "IBAN DE89370400440532013000", {"IBAN_CODE"}, set()),
    ("SWIFT", "SWIFT code DEUTDEFF", {"SWIFT_BIC"}, set()),
    ("немецкий налоговый номер", "Steuer-ID 65929970489", {"DE_TAX_ID"}, set()),
    ("французский INSEE", "NIR 255081234567846", {"FR_INSEE"}, set()),
    ("испанский DNI", "DNI 12345678Z", {"ES_DNI"}, set()),
    ("испанский NIE", "NIE X1234567L", {"ES_NIE"}, set()),
    ("итальянский codice fiscale", "Codice fiscale RSSMRA85T10A562S", {"IT_CODICE_FISCALE"}, set()),
    ("польский PESEL", "PESEL 44051401359", {"PL_PESEL"}, set()),
    ("голландский BSN", "BSN 111222333", {"NL_BSN"}, set()),
    ("шведский personnummer", "Personnummer 811218-9876", {"SE_PERSONNUMMER"}, set()),
    ("канадский SIN", "SIN 046454286", {"CA_SIN"}, set()),
    ("австралийский TFN", "TFN 123456782", {"AU_TFN"}, set()),
    ("имя в паспорте", "Surname: SMITH", {"FOREIGN_NAME"}, set()),

    # иностранные номера с ошибками — не должны считаться данными
    ("SSN с нулевой областью", "SSN: 000-12-3456", set(), {"US_SSN"}),
    ("EIN с плохим префиксом", "EIN 07-1234567", set(), {"US_EIN"}),
    ("NHS с неверной суммой", "NHS number 123 456 7890", set(), {"UK_NHS"}),
    ("DNI с неверной буквой", "DNI 12345678A", set(), {"ES_DNI"}),
    ("PESEL с неверной суммой", "PESEL 44051401358", set(), {"PL_PESEL"}),
    ("BSN с неверной суммой", "BSN 111222334", set(), {"NL_BSN"}),
    ("просто девять цифр", "Код 123456789", set(), {"US_BANK_ROUTING", "US_EIN", "US_SSN"}),
]


def main() -> int:
    from dlp_core import FileReader, SimpleDLPEngine
    from dlp_storage import DLPStorage

    config_path = os.path.join(APP, "dlp_config.yaml")
    db_path = os.path.join(tempfile.gettempdir(), f"dlp_selftest_{os.getpid()}.db")
    storage = DLPStorage(db_path)
    engine = SimpleDLPEngine(
        config_path=config_path,
        storage=storage,
        file_reader=FileReader(),
    )

    caught = missed_total = false_total = 0
    failed = []

    print(f"Проверяем правила распознавания: {len(CASES)} кейсов")
    print("=" * 78)

    for name, text, expected, forbidden in CASES:
        result = engine.inspect_text(text, source=f"selftest:{name}", persist=False)
        found = {item["type"] for item in result.get("violations", [])}

        missed = expected - found
        wrong = forbidden & found
        ok = not missed and not wrong

        caught += len(expected & found)
        missed_total += len(missed)
        false_total += len(wrong)
        if not ok:
            failed.append(name)

        mark = "OK  " if ok else "FAIL"
        detail = ""
        if missed:
            detail += f"  не найдено: {sorted(missed)}"
        if wrong:
            detail += f"  ложное: {sorted(wrong)}"
        extra = found - expected - forbidden
        if extra:
            detail += f"  дополнительно: {sorted(extra)}"

        print(f"{mark} {name:<38} {sorted(found)}{detail}")

    total_expected = sum(len(case[2]) for case in CASES)
    print("=" * 78)
    print(
        f"Найдено {caught}/{total_expected} ожидаемых типов; "
        f"пропусков: {missed_total}; ложных срабатываний: {false_total}; "
        f"кейсов с ошибкой: {len(failed)}/{len(CASES)}"
    )
    if failed:
        print("Проблемные кейсы:", ", ".join(failed))

    engine.close()
    try:
        os.remove(db_path)
    except OSError:
        pass

    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())

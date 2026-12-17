"""Консольный интерфейс и оркестратор DLP-системы."""

import os
import sys
import argparse
import logging
from typing import Optional

from dlp_core import FileReader, SimpleDLPEngine, load_settings, ocr_status
from dlp_storage import DLPStorage


def print_ocr_status(config_path: str | None = None) -> None:
    """Печатает состояние распознавания текста с изображений."""
    settings = load_settings()
    target = config_path or settings.config_path

    ocr_config = None
    try:
        import yaml

        if os.path.exists(target):
            with open(target, "r", encoding="utf-8") as file_obj:
                data = yaml.safe_load(file_obj) or {}
            if isinstance(data, dict):
                ocr_config = data.get("ocr")
    except Exception as exc:  # noqa: BLE001
        print(f"Не удалось прочитать конфиг {target}: {exc}")

    reader = FileReader(ocr_config=ocr_config)
    status = ocr_status()
    print("=" * 55)
    print("Распознавание текста с изображений (OCR)")
    print("=" * 55)
    print(f"Конфиг:               {target}")
    print(f"OCR включён:          {'да' if reader.ocr_enabled else 'нет'}")
    print(f"Найденные движки:     {', '.join(status['engines']) or 'нет'}")
    print(f"Активный движок:      {reader.ocr_engine or 'не найден'}")
    print(f"Языки:                {', '.join(reader.ocr_reader.config.languages)}")
    print(f"Сканы PDF:            {'включены' if reader.ocr_reader.config.pdf_ocr else 'выключены'}")
    steps_dir = reader.ocr_reader.steps_dir
    print(f"Папка этапов OCR:     {steps_dir if steps_dir else 'не сохраняется'}")
    print(f"Форматы изображений:  {', '.join(sorted(reader.image_extensions))}")
    print("=" * 55)
    if not reader.ocr_available:
        print("Движок не найден. Установите winsdk (Windows OCR) "
              "или Tesseract вместе с pytesseract.")


class DLPOrchestrator:
    """Управляет жизненным циклом CLI-приложения и его компонентов."""
    
    def __init__(
        self,
        config_path: str | None = None,
        webhook_url: Optional[str] = None,
        db_path: str | None = None
    ):
        """Создаёт хранилище, читатель файлов и настройки."""
        self.settings = load_settings()
        self.config_path = config_path or self.settings.config_path
        self.webhook_url = webhook_url if webhook_url is not None else self.settings.webhook_url
        self.db_path = db_path or self.settings.database_path
        
        self.storage = DLPStorage(self.db_path)
        self.file_reader = FileReader()
        self.engine = None
        
        self._setup_logging()
    
    def _setup_logging(self):
        """Настраивает журнал и вывод в консоль."""
        self.logger = logging.getLogger("DLPOrchestrator")
        self.logger.setLevel(logging.INFO)
        
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        console_formatter = logging.Formatter('%(levelname)s - %(message)s')
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)
    
    def initialize_engine(self) -> bool:
        """Инициализирует DLP-движок."""
        try:
            self.engine = SimpleDLPEngine(
                config_path=self.config_path,
                webhook_url=self.webhook_url,
                storage=self.storage,
                file_reader=self.file_reader
            )
            self.logger.info("DLP Engine успешно инициализирован")
            return True
        except Exception as e:
            self.logger.error(f"Ошибка инициализации DLP Engine: {e}")
            return False
    
    def interactive_mode(self):
        """Интерактивный режим работы с пользователем."""
        if not self.engine:
            if not self.initialize_engine():
                self.logger.error("Невозможно запустить интерактивный режим")
                return
        
        self.logger.info("=" * 60)
        self.logger.info("DLP Система - Интерактивный режим")
        self.logger.info("=" * 60)
        
        while True:
            print("\n" + "=" * 50)
            print("Доступные команды:")
            print("  1. Проверить файл")
            print("  2. Проверить директорию")
            print("  3. Проверить текст")
            print("  4. Показать статистику")
            print("  5. Экспортировать обезличенную версию")
            print("  6. Настройки политик")
            print("  0. Выход")
            print("=" * 50)
            
            choice = input("\nВыберите действие (0-6): ").strip()
            
            if choice == '0':
                self.logger.info("Завершение работы...")
                break
            elif choice == '1':
                self._check_file_interactive()
            elif choice == '2':
                self._scan_directory_interactive()
            elif choice == '3':
                self._check_text_interactive()
            elif choice == '4':
                self._show_statistics_interactive()
            elif choice == '5':
                self._export_sanitized_interactive()
            elif choice == '6':
                self._policy_settings_interactive()
            else:
                self.logger.warning("Неверный выбор. Попробуйте снова.")
    
    def _check_file_interactive(self):
        """Интерактивная проверка файла."""
        file_path = input("\nВведите путь к файлу: ").strip()
        
        if not os.path.exists(file_path):
            self.logger.error(f"Файл не найден: {file_path}")
            return
        
        self.logger.info(f"\nПроверка файла: {file_path}")
        result = self.engine.inspect_file(file_path)
        
        self._display_result(result)
    
    def _scan_directory_interactive(self):
        """Интерактивное сканирование директории."""
        dir_path = input("\nВведите путь к директории: ").strip()
        
        if not os.path.exists(dir_path) or not os.path.isdir(dir_path):
            self.logger.error(f"Директория не найдена: {dir_path}")
            return
        
        output_report = input("Имя файла отчёта (по умолчанию dlp_report.csv): ").strip()
        if not output_report:
            output_report = "dlp_report.csv"
        
        sanitize = input("Создавать обезличенные копии? (y/n, по умолчанию y): ").strip().lower()
        sanitize_files = sanitize != 'n'
        
        sanitized_dir = input("Директория для обезличенных файлов (по умолчанию sanitized): ").strip()
        if not sanitized_dir:
            sanitized_dir = self.settings.sanitized_dir
        
        self.logger.info(f"\nНачало сканирования директории: {dir_path}")
        report = self.engine.scan_directory(
            dir_path,
            output_report=output_report,
            sanitize_files=sanitize_files,
            sanitized_dir=sanitized_dir
        )
        
        self.logger.info(f"\nСканирование завершено!")
        self.logger.info(f"Всего обработано файлов: {len(report)}")
        self.logger.info(f"Отчёт сохранён в: {output_report}")
        
        violations_count = sum(1 for r in report if r['status'] == 'VIOLATION')
        errors_count = sum(1 for r in report if r['status'] == 'ERROR')
        
        self.logger.info(f"  Нарушений обнаружено: {violations_count}")
        self.logger.info(f"  Ошибок: {errors_count}")
    
    def _check_text_interactive(self):
        """Интерактивная проверка текста."""
        print("\nВведите текст для проверки (для завершения введите пустую строку):")
        lines = []
        while True:
            line = input()
            if not line:
                break
            lines.append(line)
        
        if not lines:
            self.logger.warning("Текст не введён")
            return
        
        text = "\n".join(lines)
        source = input("Укажите источник текста (опционально): ").strip()
        if not source:
            source = "user_input"
        
        self.logger.info("\nПроверка текста...")
        result = self.engine.inspect_text(text, source=source)
        
        self._display_result(result)
    
    def _show_statistics_interactive(self):
        """Интерактивный показ статистики."""
        days_input = input("\nЗа сколько дней показать статистику? (по умолчанию 7): ").strip()
        days = int(days_input) if days_input else 7
        
        stats = self.engine.get_statistics(days=days)
        
        print("\n" + "=" * 50)
        print(f"СТАТИСТИКА ЗА ПОСЛЕДНИЕ {days} ДНЕЙ")
        print("=" * 50)
        print(f"Всего проверок: {stats['total']}")
        
        for detail in stats['details']:
            status = detail['status']
            count = detail['count']
            avg_violations = detail['avg_violations']
            print(f"  {status}: {count} проверок (в среднем {avg_violations:.2f} нарушений)")
        print("=" * 50)
    
    def _export_sanitized_interactive(self):
        """Интерактивный экспорт обезличенной версии файла."""
        source_file = input("\nВведите путь к исходному файлу: ").strip()
        
        if not os.path.exists(source_file):
            self.logger.error(f"Файл не найден: {source_file}")
            return
        
        default_output = source_file.rsplit('.', 1)[0] + '_sanitized.txt'
        output_file = input(f"Путь для сохранения (по умолчанию {default_output}): ").strip()
        if not output_file:
            output_file = default_output
        
        self.logger.info(f"\nСоздание обезличенной версии...")
        success = self.engine.export_sanitized(source_file, output_file)
        
        if success:
            self.logger.info(f"✓ Обезличенная версия сохранена в: {output_file}")
        else:
            self.logger.error("✗ Ошибка при создании обезличенной версии")
    
    def _policy_settings_interactive(self):
        """Интерактивная настройка политик."""
        print("\n" + "=" * 50)
        print("ТЕКУЩИЕ ПРАВИЛА ПОЛИТИКИ:")
        print("=" * 50)
        for entity, max_allowed in self.engine.policy.rules.items():
            print(f"  {entity}: макс. {max_allowed if max_allowed > 0 else '0 (блокировка)'}")
        
        print("\nДоступные действия:")
        print("  1. Добавить/обновить правило")
        print("  2. Удалить правило")
        print("  3. Вернуться в главное меню")
        
        choice = input("\nВыберите действие (1-3): ").strip()
        
        if choice == '1':
            entity = input("Введите тип сущности (например, CREDIT_CARD): ").strip().upper()
            max_allowed = input("Максимально допустимое количество (0 для блокировки): ").strip()
            try:
                max_allowed = int(max_allowed)
                self.engine.policy.add_rule(entity, max_allowed)
                self.logger.info(f"✓ Правило добавлено/обновлено: {entity} -> {max_allowed}")
            except ValueError:
                self.logger.error("Неверное значение. Введите число.")
        elif choice == '2':
            entity = input("Введите тип сущности для удаления: ").strip().upper()
            self.engine.policy.remove_rule(entity)
            self.logger.info(f"✓ Правило удалено: {entity}")
    
    def _display_result(self, result: dict):
        """Выводит результат проверки."""
        print("\n" + "=" * 60)
        print(f"РЕЗУЛЬТАТ ПРОВЕРКИ: {result['status']}")
        print("=" * 60)
        
        if result['status'] == 'ERROR':
            print(f"Ошибка: {result.get('error', 'Неизвестная ошибка')}")
            return
        
        if result.get('violations'):
            print(f"\nНайдено нарушений: {len(result['violations'])}")
            print("-" * 40)
            
            violation_types = {}
            for v in result['violations']:
                vtype = v['type']
                if vtype not in violation_types:
                    violation_types[vtype] = []
                violation_types[vtype].append(v['snippet'])
            
            for vtype, snippets in violation_types.items():
                print(f"\n  [{vtype}] - {len(snippets)} совпадений:")
                for snippet in snippets[:3]:
                    print(f"      \"{snippet}\"")
                if len(snippets) > 3:
                    print(f"      ... и ещё {len(snippets) - 3}")
            
            if 'policy_decision' in result:
                decision = result['policy_decision']
                print(f"\n  Решение политики: {decision['action'].upper()}")
                print(f"  Причина: {decision['reason']}")
        else:
            print("\n✓ Нарушений не обнаружено")
        
        if result.get('sanitized_data') and result['status'] == 'VIOLATION':
            print("\n" + "-" * 40)
            print("Превью обезличенного текста (первые 200 символов):")
            preview = result['sanitized_data'][:200].replace('\n', ' ')
            print(f"  {preview}...")
        
        print("\n" + "=" * 60)
    
    def batch_process(self, sources: list, mode: str = 'files'):
        """Обрабатывает список файлов или текстов."""
        if not self.engine:
            if not self.initialize_engine():
                self.logger.error("Невозможно выполнить пакетную обработку")
                return []
        
        results = []
        
        for i, source in enumerate(sources, 1):
            self.logger.info(f"Обработка {i}/{len(sources)}: {source}")
            
            if mode == 'files':
                if os.path.exists(source):
                    result = self.engine.inspect_file(source)
                else:
                    self.logger.error(f"Файл не найден: {source}")
                    result = {"status": "ERROR", "error": "File not found"}
            else:
                result = self.engine.inspect_text(source, source=f"batch_text_{i}")
            
            results.append(result)
        
        violations = sum(1 for r in results if r['status'] == 'VIOLATION')
        clean = sum(1 for r in results if r['status'] == 'CLEAN')
        errors = sum(1 for r in results if r['status'] == 'ERROR')
        
        self.logger.info("\n" + "=" * 50)
        self.logger.info("ПАКЕТНАЯ ОБРАБОТКА ЗАВЕРШЕНА")
        self.logger.info(f"  Всего: {len(results)}")
        self.logger.info(f"  Нарушений: {violations}")
        self.logger.info(f"  Чистых: {clean}")
        self.logger.info(f"  Ошибок: {errors}")
        print("=" * 50)
        
        return results
    
    def cleanup(self):
        """Освобождает ресурсы перед завершением."""
        if self.storage:
            self.storage.close()
        self.logger.info("Ресурсы освобождены")


def main():
    """Точка входа в приложение."""
    
    parser = argparse.ArgumentParser(
        description="DLP Система для обнаружения и маскирования конфиденциальных данных",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  # Интерактивный режим
  python main.py
  
  # Проверка одного файла
  python main.py --file document.docx
  
  # Сканирование директории
  python main.py --directory ./documents --report my_report.csv
  
  # Пакетная обработка файлов
  python main.py --batch files.txt --mode files
  
  # Пакетная обработка текстов из файла
  python main.py --batch texts.txt --mode texts
  
  # Показать статистику
  python main.py --stats --days 14
        """
    )
    
    parser.add_argument(
        '--file', '-f',
        type=str,
        help='Путь к файлу для проверки'
    )
    
    parser.add_argument(
        '--directory', '-d',
        type=str,
        help='Путь к директории для сканирования'
    )
    
    parser.add_argument(
        '--batch', '-b',
        type=str,
        help='Файл со списком источников для пакетной обработки'
    )
    
    parser.add_argument(
        '--mode', '-m',
        choices=['files', 'texts'],
        default='files',
        help='Режим пакетной обработки (по умолчанию: files)'
    )
    
    parser.add_argument(
        '--report', '-r',
        type=str,
        default='dlp_report.csv',
        help='Имя файла отчёта (по умолчанию: dlp_report.csv)'
    )
    
    parser.add_argument(
        '--stats', '-s',
        action='store_true',
        help='Показать статистику'
    )
    
    parser.add_argument(
        '--days',
        type=int,
        default=7,
        help='Количество дней для статистики (по умолчанию: 7)'
    )
    
    parser.add_argument(
        '--config',
        type=str,
        default=None,
        help='Путь к файлу конфигурации (по умолчанию: dlp_config.yaml)'
    )
    
    parser.add_argument(
        '--webhook',
        type=str,
        help='URL для вебхук уведомлений'
    )
    
    parser.add_argument(
        '--db',
        type=str,
        default=None,
        help='Путь к файлу базы данных (по умолчанию: dlp_inspections.db)'
    )
    
    parser.add_argument(
        '--no-interactive',
        action='store_true',
        help='Запретить переход в интерактивный режим (только выполнение указанных команд)'
    )

    parser.add_argument(
        '--no-ocr',
        action='store_true',
        help='Отключить распознавание текста с изображений (OCR) на время запуска'
    )

    parser.add_argument(
        '--ocr-check',
        action='store_true',
        help='Показать состояние распознавания текста с изображений и выйти'
    )
    
    args = parser.parse_args()

    if args.ocr_check:
        print_ocr_status(args.config)
        return
    
    orchestrator = DLPOrchestrator(
        config_path=args.config,
        webhook_url=args.webhook,
        db_path=args.db
    )
    
    try:
        if not orchestrator.initialize_engine():
            print("Ошибка: Не удалось инициализировать DLP Engine")
            sys.exit(1)

        if args.no_ocr:
            orchestrator.file_reader.set_ocr_enabled(False)
            print("OCR отключён: изображения при проверке пропускаются")
        
        executed = False
        
        if args.stats:
            stats = orchestrator.engine.get_statistics(days=args.days)
            print("\n" + "=" * 50)
            print(f"СТАТИСТИКА ЗА ПОСЛЕДНИЕ {args.days} ДНЕЙ")
            print("=" * 50)
            print(f"Всего проверок: {stats['total']}")
            for detail in stats['details']:
                print(f"  {detail['status']}: {detail['count']} проверок")
            executed = True
        
        if args.file:
            print(f"\nПроверка файла: {args.file}")
            result = orchestrator.engine.inspect_file(args.file)
            orchestrator._display_result(result)
            executed = True
        
        if args.directory:
            print(f"\nСканирование директории: {args.directory}")
            report = orchestrator.engine.scan_directory(
                args.directory,
                output_report=args.report,
                sanitized_dir=orchestrator.settings.sanitized_dir,
            )
            print(f"\nСканирование завершено. Отчёт сохранён в {args.report}")
            executed = True
        
        if args.batch:
            if not os.path.exists(args.batch):
                print(f"Ошибка: Файл {args.batch} не найден")
                sys.exit(1)
            
            with open(args.batch, 'r', encoding='utf-8') as f:
                sources = [line.strip() for line in f if line.strip()]
            
            print(f"\nПакетная обработка {len(sources)} источников в режиме {args.mode}")
            orchestrator.batch_process(sources, mode=args.mode)
            executed = True
        
        if not executed and not args.no_interactive:
            orchestrator.interactive_mode()
        elif not executed and args.no_interactive:
            print("Не указаны команды для выполнения. Используйте --help для справки.")
    
    except KeyboardInterrupt:
        print("\n\nПрерывание работы пользователем")
    except Exception as e:
        print(f"\nКритическая ошибка: {e}")
        logging.error(f"Critical error in main: {e}", exc_info=True)
        sys.exit(1)
    finally:
        orchestrator.cleanup()


if __name__ == "__main__":
    main()

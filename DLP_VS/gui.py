"""Графический интерфейс DLP-системы."""

import json
import logging
import os
import queue
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from datetime import datetime
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dlp_admin import AdminAccess, AdminStubService
from dlp_core import (
    FileReader,
    SimpleDLPEngine,
    create_default_config,
    default_config,
    load_settings,
    setup_logging,
)
from dlp_service.block_state import BlockStateStore
from dlp_storage import DLPStorage
from dlp_core.scanning import collect_files, sanitized_path_for, write_sanitized_copy


# ── Цвета ──────────────────────────────────────────────────────────────────
CLR = {
    'bg':           '#1e1e2e',
    'bg2':          '#2a2a3d',
    'bg3':          '#313149',
    'accent':       '#7c6af7',
    'accent_hover': '#9b8df9',
    'fg':           '#cdd6f4',
    'fg_dim':       '#6c7086',
    'green':        '#a6e3a1',
    'red':          '#f38ba8',
    'orange':       '#fab387',
    'yellow':       '#f9e2af',
    'row_alt':      '#252538',
    'select':       '#45475a',
    'border':       '#313149',
}

TYPE_COLORS = {
    'EMAIL_ADDRESS':       '#89dceb',
    'CREDIT_CARD':         '#f38ba8',
    'PHONE_NUMBER':        '#a6e3a1',
    'US_SSN':              '#fab387',
    'COMPANY_PROJECT_ID':  '#f9e2af',
    'INTERNAL_PROJECT_CODE': '#cba6f7',
    'API_KEY':             '#f38ba8',
    'DEFAULT':             '#cdd6f4',
}

POLICY_ACTION_LABELS = {
    'mask': 'Маскировать',
    'block': 'Блокировать',
}

POLICY_ACTION_VALUES = {label: value for value, label in POLICY_ACTION_LABELS.items()}

OCR_ENGINE_LABELS = {
    'windows': 'Windows OCR',
    'tesseract': 'Tesseract OCR',
}

HISTORY_FILTERS = {
    'все': None,
    'нарушения': 'VIOLATION',
    'чистые': 'CLEAN',
    'ошибки': 'ERROR',
}

ENTITY_DESCRIPTIONS = {
    'CREDIT_CARD': 'номер банковской карты (проверка по Луну)',
    'EMAIL_ADDRESS': 'адрес электронной почты',
    'PHONE_NUMBER': 'телефон в международном формате (+…)',
    'RU_PHONE_NUMBER': 'российский телефон (+7, 8, 999…)',
    'US_SSN': 'американский номер соцстрахования',
    'RU_PASSPORT': 'паспорт РФ: серия и номер',
    'RU_SNILS': 'СНИЛС (страховой номер)',
    'RU_INN': 'ИНН организации или ИП',
    'RU_OGRN': 'ОГРН организации',
    'RU_OGRNIP': 'ОГРНИП предпринимателя',
    'RU_KPP': 'КПП налогового органа',
    'RU_BIK': 'БИК банка',
    'RU_ACCOUNT': 'расчётный счёт (20 цифр)',
    'RU_FIO': 'ФИО человека',
    'PASSWORD': 'пароль в тексте',
    'API_KEY': 'ключи API и токены (AWS, GitHub, JWT…)',
    'PRIVATE_KEY': 'приватный ключ',
    'IBAN_CODE': 'международный номер счёта IBAN',
    'INTERNAL_PROJECT_CODE': 'внутренний код проекта (PRJ-…)',
    'COMPANY_PROJECT_ID': 'код проекта компании',
    'US_ITIN': 'американский ITIN (налоговый номер)',
    'US_EIN': 'американский EIN (номер работодателя)',
    'US_BANK_ROUTING': 'американский routing number банка',
    'US_DRIVER_LICENSE': 'американские водительские права',
    'FOREIGN_PASSPORT': 'номер иностранного паспорта (US, UK и др.)',
    'PASSPORT_MRZ': 'машинно-читаемая зона паспорта (MRZ)',
    'FOREIGN_NAME': 'имя в иностранном документе',
    'UK_NHS': 'британский номер NHS',
    'UK_NINO': 'британский номер National Insurance',
    'SWIFT_BIC': 'SWIFT/BIC код банка',
    'DE_TAX_ID': 'немецкий налоговый номер (Steuer-ID)',
    'FR_INSEE': 'французский INSEE/NIR',
    'ES_DNI': 'испанский DNI/NIF',
    'ES_NIE': 'испанский NIE',
    'IT_CODICE_FISCALE': 'итальянский codice fiscale',
    'PL_PESEL': 'польский PESEL',
    'NL_BSN': 'голландский BSN',
    'SE_PERSONNUMMER': 'шведский personnummer',
    'CA_SIN': 'канадский SIN',
    'AU_TFN': 'австралийский TFN',
}


# ── Главное окно ───────────────────────────────────────────────────────────

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('DLP — Анализ конфиденциальных данных')
        self.geometry('1240x820')
        self.minsize(900, 600)
        self.configure(bg=CLR['bg'])

        self._init_dlp_components()
        
        self._scanning = False
        self._current_scan_thread = None
        self._scan_cancel = threading.Event()
        self._scan_queue: Optional[queue.Queue] = None
        self._scan_total = 0
        self._scan_done_count = 0
        self._results_by_iid: dict[str, dict] = {}
        self._parent_by_iid: dict[str, str] = {}
        self._selected_result: Optional[dict] = None
        
        self._apply_styles()
        self._build_ui()
        self._apply_gui_state()
        
        self.protocol('WM_DELETE_WINDOW', self._on_close)

    def _init_dlp_components(self):
        """Инициализирует настройки, хранилище и DLP-движок."""
        try:
            self.settings = load_settings()
            setup_logging(self.settings.log_path)
            self.logger = logging.getLogger('DLP.GUI')

            config_path = self.settings.config_path
            if not os.path.exists(config_path):
                os.makedirs(os.path.dirname(config_path) or ".", exist_ok=True)
                self._create_default_config(config_path)
            
            self.storage = DLPStorage(self.settings.database_path)
            self.admin_service = AdminStubService(
                self.storage,
                AdminAccess(
                    username=self.settings.admin_username,
                    password=self.settings.admin_password,
                ),
            )
            self.block_state = BlockStateStore(self.settings.block_state_path)
            
            self.file_reader = FileReader()
            
            self.engine = SimpleDLPEngine(
                config_path=config_path,
                webhook_url=self.settings.webhook_url,
                storage=self.storage,
                file_reader=self.file_reader
            )
            
        except Exception as e:
            messagebox.showerror("Ошибка инициализации", f"Не удалось инициализировать DLP Engine:\n{e}")
            raise

    def _create_default_config(self, config_path: str):
        """Создаёт конфиг по умолчанию."""
        create_default_config(config_path)

    # ── Стили ──────────────────────────────────────────────────────────────

    def _apply_styles(self):
        s = ttk.Style(self)
        s.theme_use('default')

        s.configure('.',
            background=CLR['bg'],
            foreground=CLR['fg'],
            fieldbackground=CLR['bg2'],
            troughcolor=CLR['bg3'],
            selectbackground=CLR['accent'],
            selectforeground=CLR['fg'],
            font=('Segoe UI', 10),
        )
        s.configure('TNotebook',        background=CLR['bg'],  borderwidth=0)
        s.configure('TNotebook.Tab',    background=CLR['bg2'], foreground=CLR['fg_dim'],
                    padding=(16, 8), borderwidth=0)
        s.map('TNotebook.Tab',
            background=[('selected', CLR['bg3']),  ('active', CLR['bg3'])],
            foreground=[('selected', CLR['fg']),   ('active', CLR['fg'])],
        )
        s.configure('TFrame',      background=CLR['bg'])
        s.configure('TLabel',      background=CLR['bg'],  foreground=CLR['fg'])
        s.configure('Dim.TLabel',  background=CLR['bg'],  foreground=CLR['fg_dim'])
        s.configure('TEntry',      fieldbackground=CLR['bg2'], foreground=CLR['fg'],
                    insertcolor=CLR['fg'], borderwidth=1, relief='flat')
        s.configure('TCombobox',
                    fieldbackground=CLR['bg2'], background=CLR['bg3'],
                    foreground=CLR['fg'], arrowcolor=CLR['fg'],
                    insertcolor=CLR['fg'], borderwidth=1, relief='flat',
                    selectbackground=CLR['accent'], selectforeground='white')
        s.map('TCombobox',
              fieldbackground=[('readonly', CLR['bg2']), ('disabled', CLR['bg3'])],
              foreground=[('readonly', CLR['fg']), ('disabled', CLR['fg_dim'])],
              background=[('active', CLR['bg2'])],
              arrowcolor=[('active', CLR['accent']), ('disabled', CLR['fg_dim'])])
        s.configure('TSpinbox',
                    fieldbackground=CLR['bg2'], background=CLR['bg3'],
                    foreground=CLR['fg'], arrowcolor=CLR['fg'],
                    insertcolor=CLR['fg'], borderwidth=1, relief='flat')
        s.map('TSpinbox',
              fieldbackground=[('disabled', CLR['bg3'])],
              foreground=[('disabled', CLR['fg_dim'])],
              arrowcolor=[('active', CLR['accent']), ('disabled', CLR['fg_dim'])])
        self.option_add('*TCombobox*Listbox.background', CLR['bg2'])
        self.option_add('*TCombobox*Listbox.foreground', CLR['fg'])
        self.option_add('*TCombobox*Listbox.selectBackground', CLR['accent'])
        self.option_add('*TCombobox*Listbox.selectForeground', 'white')
        s.configure('TButton',     background=CLR['bg3'], foreground=CLR['fg'],
                    borderwidth=0, padding=(12, 6), relief='flat')
        s.map('TButton',
            background=[('active', CLR['bg2'])],
        )
        s.configure('Accent.TButton', background=CLR['accent'], foreground='white',
                    borderwidth=0, padding=(14, 7), font=('Segoe UI', 10, 'bold'))
        s.map('Accent.TButton',
            background=[('active', CLR['accent_hover'])],
        )
        s.configure('TProgressbar', troughcolor=CLR['bg3'],
                    background=CLR['accent'], thickness=4)
        s.configure('Treeview',
            background=CLR['bg2'],
            foreground=CLR['fg'],
            fieldbackground=CLR['bg2'],
            rowheight=26,
            borderwidth=0,
        )
        s.configure('Treeview.Heading',
            background=CLR['bg3'],
            foreground=CLR['fg_dim'],
            relief='flat',
            borderwidth=0,
        )
        s.map('Treeview',
            background=[('selected', CLR['select'])],
            foreground=[('selected', CLR['fg'])],
        )
        s.configure('TScrollbar', background=CLR['bg3'], troughcolor=CLR['bg'],
                    borderwidth=0, arrowsize=12)

    # ── Компоновка ─────────────────────────────────────────────────────────

    def _build_ui(self):
        header = tk.Frame(self, bg=CLR['bg'], pady=12)
        header.pack(fill='x', padx=20)
        tk.Label(header, text='DLP', bg=CLR['bg'], fg=CLR['accent'],
                 font=('Segoe UI', 18, 'bold')).pack(side='left')
        tk.Label(header, text='  Анализ конфиденциальных данных', bg=CLR['bg'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 12)).pack(side='left', pady=4)

        sep = tk.Frame(self, bg=CLR['border'], height=1)
        sep.pack(fill='x')

        nb = ttk.Notebook(self)
        nb.pack(fill='both', expand=True, padx=0, pady=0)

        scan_tab = ttk.Frame(nb)
        stats_tab = ttk.Frame(nb)
        policy_tab = ttk.Frame(nb)
        
        nb.add(scan_tab,  text='  Сканирование  ')
        nb.add(stats_tab, text='  Админ: нарушения  ')
        nb.add(policy_tab, text='  Админ: политики  ')
        
        nb.bind('<<NotebookTabChanged>>', lambda e: self._on_tab_change(nb))

        self._build_scan_tab(scan_tab)
        self._build_stats_tab(stats_tab)
        self._build_policy_tab(policy_tab)

        status_bar = tk.Frame(self, bg=CLR['bg3'], height=28)
        status_bar.pack(fill='x', side='bottom')
        status_bar.pack_propagate(False)
        self._status_var = tk.StringVar(value=self._ocr_status_text())
        tk.Label(status_bar, textvariable=self._status_var, bg=CLR['bg3'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 9), padx=12).pack(side='left', fill='y')

    def _ocr_status_text(self) -> str:
        """Строка состояния с информацией о доступности OCR."""
        engine = self.file_reader.ocr_engine
        if not self.file_reader.ocr_enabled:
            return 'Готов к работе · OCR выключен (изображения не проверяются)'
        if not engine:
            return 'Готов к работе · OCR недоступен: установите winsdk или Tesseract'
        label = OCR_ENGINE_LABELS.get(engine, engine)
        languages = ', '.join(self.file_reader.ocr_reader.config.languages)
        return f'Готов к работе · OCR: {label} ({languages})'

    # ── Вкладка «Сканирование» ─────────────────────────────────────────────

    def _build_scan_tab(self, parent):
        top = tk.Frame(parent, bg=CLR['bg'], padx=16, pady=14)
        top.pack(fill='x')

        tk.Label(top, text='Путь:', bg=CLR['bg'], fg=CLR['fg_dim'],
                 font=('Segoe UI', 9)).grid(row=0, column=0, sticky='w', padx=(0, 8))

        self._path_var = tk.StringVar()
        path_entry = ttk.Entry(top, textvariable=self._path_var, width=60,
                               font=('Segoe UI', 10))
        path_entry.grid(row=0, column=1, sticky='ew', padx=(0, 8))
        top.columnconfigure(1, weight=1)

        ttk.Button(top, text='Файл',   command=self._browse_file).grid(row=0, column=2, padx=2)
        ttk.Button(top, text='Папка',  command=self._browse_dir).grid(row=0, column=3, padx=2)

        self._scan_btn = ttk.Button(top, text='Сканировать',
                                    style='Accent.TButton', command=self._start_scan)
        self._scan_btn.grid(row=0, column=4, padx=(12, 0))

        self._cancel_btn = ttk.Button(top, text='Остановить',
                                      command=self._cancel_scan, state='disabled')
        self._cancel_btn.grid(row=0, column=5, padx=(6, 0))

        options_frame = tk.Frame(top, bg=CLR['bg'])
        options_frame.grid(row=1, column=0, columnspan=5, sticky='w', pady=(10, 0))
        
        self._sanitize_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options_frame, text='Создавать обезличенные копии',
                       variable=self._sanitize_var).pack(side='left', padx=(0, 16))
        
        tk.Label(options_frame, text='Директория для обезличенных файлов:',
                bg=CLR['bg'], fg=CLR['fg_dim']).pack(side='left')
        self._sanitized_dir_var = tk.StringVar(value=self.settings.sanitized_dir)
        ttk.Entry(options_frame, textvariable=self._sanitized_dir_var, width=20).pack(side='left', padx=6)

        self._ocr_var = tk.BooleanVar(value=self.file_reader.ocr_enabled)
        ttk.Checkbutton(options_frame, text='OCR: читать текст с картинок',
                        variable=self._ocr_var,
                        command=self._toggle_ocr).pack(side='left', padx=(16, 0))

        self._progress = ttk.Progressbar(parent, mode='indeterminate', style='TProgressbar')
        self._progress.pack(fill='x', padx=16)

        self._progress_var = tk.StringVar(value='')
        tk.Label(parent, textvariable=self._progress_var, bg=CLR['bg'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 9), padx=16,
                 anchor='w').pack(fill='x', pady=(2, 0))

        summary_row = tk.Frame(parent, bg=CLR['bg'], padx=16, pady=6)
        summary_row.pack(fill='x')
        self._summary_var = tk.StringVar(value='')
        tk.Label(summary_row, textvariable=self._summary_var,
                 bg=CLR['bg'], fg=CLR['fg_dim'], font=('Segoe UI', 9)).pack(side='left')

        btn_frame = tk.Frame(summary_row, bg=CLR['bg'])
        btn_frame.pack(side='right')
        
        export_btn = ttk.Button(btn_frame, text='Экспорт CSV', command=self._export_csv)
        export_btn.pack(side='left', padx=4)
        
        export_sanitized_btn = ttk.Button(btn_frame, text='Экспорт обезличенной версии',
                                         command=self._export_sanitized_file)
        export_sanitized_btn.pack(side='left')

        tree_frame = tk.Frame(parent, bg=CLR['bg'], padx=16)
        tree_frame.pack(fill='both', expand=True, pady=(0, 8))

        cols = ('file', 'status', 'type', 'fragment', 'position')
        self._tree = ttk.Treeview(tree_frame, columns=cols, show='tree headings',
                                  selectmode='browse')

        self._tree.heading('#0',       text='',         anchor='w')
        self._tree.heading('file',     text='Файл',     anchor='w')
        self._tree.heading('status',   text='Статус',   anchor='w')
        self._tree.heading('type',     text='Тип',      anchor='w')
        self._tree.heading('fragment', text='Фрагмент', anchor='w')
        self._tree.heading('position', text='Строка',   anchor='center')

        self._tree.column('#0',       width=22,  stretch=False)
        self._tree.column('file',     width=280, stretch=True,  minwidth=120)
        self._tree.column('status',   width=100, stretch=False, minwidth=80)
        self._tree.column('type',     width=140, stretch=False, minwidth=80)
        self._tree.column('fragment', width=340, stretch=True,  minwidth=100)
        self._tree.column('position', width=80,  stretch=False, anchor='center')

        self._tree.tag_configure('violation', foreground=CLR['red'])
        self._tree.tag_configure('clean',     foreground=CLR['green'])
        self._tree.tag_configure('error',     foreground=CLR['orange'])
        self._tree.tag_configure('child',     foreground=CLR['fg'])
        self._tree.tag_configure('alt',       background=CLR['row_alt'])

        vsb = ttk.Scrollbar(tree_frame, orient='vertical',   command=self._tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient='horizontal', command=self._tree.xview)
        self._tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self._tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        tree_frame.rowconfigure(0, weight=1)
        tree_frame.columnconfigure(0, weight=1)

        self._last_results: list = []
        self._tree.bind('<<TreeviewSelect>>', self._on_tree_select)
        self._tree.bind('<Double-1>', self._on_tree_double_click)

        self._build_details_panel(parent)

    # ── Панель деталей ─────────────────────────────────────────────────────

    def _build_details_panel(self, parent):
        panel = tk.Frame(parent, bg=CLR['bg2'], padx=16, pady=10)
        panel.pack(fill='x', padx=16, pady=(0, 12))

        info = tk.Frame(panel, bg=CLR['bg2'])
        info.pack(side='left', fill='both', expand=True)

        self._detail_title_var = tk.StringVar(value='Выберите файл в списке')
        tk.Label(info, textvariable=self._detail_title_var, bg=CLR['bg2'],
                 fg=CLR['fg'], font=('Segoe UI', 10, 'bold'),
                 anchor='w', justify='left').pack(fill='x')

        self._detail_info_var = tk.StringVar(value='')
        tk.Label(info, textvariable=self._detail_info_var, bg=CLR['bg2'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 9),
                 anchor='w', justify='left').pack(fill='x', pady=(4, 0))

        self._detail_vars: list = []
        for _ in range(3):
            var = tk.StringVar(value='')
            self._detail_vars.append(var)
            tk.Label(info, textvariable=var, bg=CLR['bg2'], fg=CLR['fg'],
                     font=('Segoe UI', 9), anchor='w',
                     justify='left').pack(fill='x')

        buttons = tk.Frame(panel, bg=CLR['bg2'])
        buttons.pack(side='right', anchor='n')

        self._preview_btn = ttk.Button(buttons, text='Показать текст',
                                       command=self._preview_selected, state='disabled')
        self._preview_btn.pack(fill='x', pady=2)

        self._save_sanitized_btn = ttk.Button(buttons, text='Сохранить обезличенную копию',
                                              command=self._save_sanitized_selected,
                                              state='disabled')
        self._save_sanitized_btn.pack(fill='x', pady=2)

        self._open_file_btn = ttk.Button(buttons, text='Открыть исходный файл',
                                         command=self._open_selected_file, state='disabled')
        self._open_file_btn.pack(fill='x', pady=2)

    # ── Вкладка «Статистика» ───────────────────────────────────────────────

    def _build_stats_tab(self, parent):
        ctrl = tk.Frame(parent, bg=CLR['bg'], padx=16, pady=12)
        ctrl.pack(fill='x')

        tk.Label(ctrl, text='Период:', bg=CLR['bg'], fg=CLR['fg_dim']).pack(side='left')
        self._days_var = tk.StringVar(value='7')
        ttk.Entry(ctrl, textvariable=self._days_var, width=5).pack(side='left', padx=6)
        tk.Label(ctrl, text='дней', bg=CLR['bg'], fg=CLR['fg_dim']).pack(side='left')
        ttk.Button(ctrl, text='Обновить', command=self._refresh_stats).pack(side='left', padx=12)

        tk.Label(ctrl, text='Показать:', bg=CLR['bg'], fg=CLR['fg_dim']).pack(side='left', padx=(8, 0))
        self._history_filter_var = tk.StringVar(value='все')
        filter_combo = ttk.Combobox(
            ctrl,
            textvariable=self._history_filter_var,
            values=tuple(HISTORY_FILTERS),
            width=12,
            state='readonly',
        )
        filter_combo.pack(side='left', padx=6)
        filter_combo.bind('<<ComboboxSelected>>', lambda event: self._render_history())

        tk.Label(ctrl, text='Поиск:', bg=CLR['bg'], fg=CLR['fg_dim']).pack(side='left', padx=(10, 0))
        self._history_search_var = tk.StringVar()
        ttk.Entry(ctrl, textvariable=self._history_search_var, width=24).pack(side='left', padx=6)
        self._history_search_var.trace_add('write', lambda *_: self._render_history())

        ttk.Button(ctrl, text='Войти как администратор',
                   command=self._login_admin).pack(side='right')

        sep = tk.Frame(parent, bg=CLR['border'], height=1)
        sep.pack(fill='x', padx=16)

        self._stats_frame = tk.Frame(parent, bg=CLR['bg'], padx=16, pady=14)
        self._stats_frame.pack(fill='both', expand=True)

        self._stat_cards: dict = {}
        statuses = [
            ('VIOLATION', CLR['red'], 'Нарушения'),
            ('CLEAN', CLR['green'], 'Чистые'),
            ('ERROR', CLR['orange'], 'Ошибки'),
        ]

        for i, (key, color, title) in enumerate(statuses):
            card = tk.Frame(self._stats_frame, bg=CLR['bg2'], padx=20, pady=14,
                            highlightthickness=1, highlightbackground=color)
            card.grid(row=0, column=i, padx=(0, 12), sticky='nsew')
            self._stats_frame.columnconfigure(i, weight=1)

            tk.Label(card, text=title, bg=CLR['bg2'], fg=color,
                     font=('Segoe UI', 9, 'bold')).pack()
            count_lbl = tk.Label(card, text='—', bg=CLR['bg2'], fg=CLR['fg'],
                                 font=('Segoe UI', 30, 'bold'))
            count_lbl.pack(pady=2)
            avg_lbl = tk.Label(card, text='среднее нарушений: —', bg=CLR['bg2'],
                               fg=CLR['fg_dim'], font=('Segoe UI', 9))
            avg_lbl.pack()
            self._stat_cards[key] = (count_lbl, avg_lbl)

        self._total_lbl = tk.Label(self._stats_frame, text='', bg=CLR['bg'],
                                   fg=CLR['fg_dim'], font=('Segoe UI', 10))
        self._total_lbl.grid(row=1, column=0, columnspan=4, sticky='w', pady=(12, 0))

        actions = tk.Frame(self._stats_frame, bg=CLR['bg'])
        actions.grid(row=2, column=0, columnspan=4, sticky='ew', pady=(14, 8))

        tk.Label(actions, text='Детальная история', bg=CLR['bg'], fg=CLR['fg'],
                 font=('Segoe UI', 11, 'bold')).pack(side='left')

        self._history_count_var = tk.StringVar(value='')
        tk.Label(actions, textvariable=self._history_count_var, bg=CLR['bg'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 9)).pack(side='left', padx=12)

        ttk.Button(actions, text='Удалить выбранные',
                   command=self._delete_selected_inspections).pack(side='right', padx=(6, 0))
        ttk.Button(actions, text='Удалить старше N дней',
                   command=self._delete_old_inspections).pack(side='right', padx=(6, 0))
        ttk.Button(actions, text='Очистить всё',
                   command=self._delete_all_inspections).pack(side='right')

        history_frame = tk.Frame(self._stats_frame, bg=CLR['bg'])
        history_frame.grid(row=3, column=0, columnspan=4, sticky='nsew')
        self._stats_frame.rowconfigure(3, weight=1)

        cols = ('timestamp', 'violation_type', 'actor', 'source', 'message', 'policy_action', 'unblock')
        self._history_tree = ttk.Treeview(history_frame, columns=cols, show='headings',
                                          height=10, selectmode='extended')
        self._history_computers: dict[str, str] = {}
        self._history_ids: dict[str, int] = {}
        self._history_all: list = []

        self._history_tree.heading('timestamp', text='Время', anchor='w')
        self._history_tree.heading('violation_type', text='Что найдено', anchor='w')
        self._history_tree.heading('actor', text='Компьютер / пользователь', anchor='w')
        self._history_tree.heading('source', text='Источник', anchor='w')
        self._history_tree.heading('message', text='Фрагмент', anchor='w')
        self._history_tree.heading('policy_action', text='Действие', anchor='w')
        self._history_tree.heading('unblock', text='Доступ', anchor='center')

        self._history_tree.column('timestamp', width=130, stretch=False)
        self._history_tree.column('violation_type', width=160, stretch=False)
        self._history_tree.column('actor', width=170, stretch=False)
        self._history_tree.column('source', width=210, stretch=True)
        self._history_tree.column('message', width=340, stretch=True)
        self._history_tree.column('policy_action', width=80, stretch=False)
        self._history_tree.column('unblock', width=120, stretch=False, anchor='center')

        hist_vsb = ttk.Scrollbar(history_frame, orient='vertical', command=self._history_tree.yview)
        self._history_tree.configure(yscrollcommand=hist_vsb.set)

        self._history_tree.pack(side='left', fill='both', expand=True)
        hist_vsb.pack(side='right', fill='y')
        self._history_tree.bind('<ButtonRelease-1>', self._on_history_click)
        self._history_tree.bind('<Delete>', lambda event: self._delete_selected_inspections())

    # ── Вкладка «Политики» ─────────────────────────────────────────────────

    def _build_policy_tab(self, parent):
        header = tk.Frame(parent, bg=CLR['bg'], padx=16, pady=12)
        header.pack(fill='x')

        tk.Label(header, text='Правила политики', bg=CLR['bg'], fg=CLR['fg'],
                 font=('Segoe UI', 11, 'bold')).pack(anchor='w')
        tk.Label(
            header,
            text=('Правило говорит, что делать, когда в файле найдены данные выбранного типа. '
                  'Допуск — сколько совпадений ещё допустимо; при превышении срабатывает действие. '
                  'Ноль означает «реагировать на первое совпадение».'),
            bg=CLR['bg'], fg=CLR['fg_dim'], font=('Segoe UI', 9),
            justify='left', wraplength=1080,
        ).pack(anchor='w', pady=(4, 0))

        body = tk.Frame(parent, bg=CLR['bg'], padx=16)
        body.pack(fill='both', expand=True)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)

        # ── Слева: список правил ───────────────────────────────────────────
        left = tk.Frame(body, bg=CLR['bg'])
        left.grid(row=0, column=0, sticky='nsew', padx=(0, 12))

        toolbar = tk.Frame(left, bg=CLR['bg'])
        toolbar.pack(fill='x')
        ttk.Button(toolbar, text='Новое правило', style='Accent.TButton',
                   command=self._policy_new_rule).pack(side='left')
        ttk.Button(toolbar, text='Удалить выбранное',
                   command=self._policy_delete_selected).pack(side='left', padx=6)
        ttk.Button(toolbar, text='Вернуть все умолчания',
                   command=self._policy_reset_all).pack(side='right')

        search_row = tk.Frame(left, bg=CLR['bg'])
        search_row.pack(fill='x', pady=(8, 6))
        tk.Label(search_row, text='Поиск:', bg=CLR['bg'], fg=CLR['fg_dim']).pack(side='left')
        self._policy_search_var = tk.StringVar()
        ttk.Entry(search_row, textvariable=self._policy_search_var).pack(
            side='left', fill='x', expand=True, padx=6
        )
        self._policy_search_var.trace_add('write', lambda *_: self._render_policy_rules())

        tree_frame = tk.Frame(left, bg=CLR['bg'])
        tree_frame.pack(fill='both', expand=True)

        cols = ('entity', 'description', 'max_allowed', 'policy_action')
        self._rules_tree = ttk.Treeview(tree_frame, columns=cols, show='headings', height=12)

        self._rules_tree.heading('entity', text='Тип данных', anchor='w')
        self._rules_tree.heading('description', text='Что ищется', anchor='w')
        self._rules_tree.heading('max_allowed', text='Допуск', anchor='center')
        self._rules_tree.heading('policy_action', text='Действие', anchor='w')

        self._rules_tree.column('entity', width=190, stretch=False)
        self._rules_tree.column('description', width=300, stretch=True)
        self._rules_tree.column('max_allowed', width=70, stretch=False, anchor='center')
        self._rules_tree.column('policy_action', width=120, stretch=False)

        self._rules_tree.tag_configure('configured', foreground=CLR['fg'])
        self._rules_tree.tag_configure('unconfigured', foreground=CLR['fg_dim'])

        rules_vsb = ttk.Scrollbar(tree_frame, orient='vertical', command=self._rules_tree.yview)
        self._rules_tree.configure(yscrollcommand=rules_vsb.set)
        self._rules_tree.pack(side='left', fill='both', expand=True)
        rules_vsb.pack(side='right', fill='y')

        self._rules_tree.bind('<<TreeviewSelect>>', self._on_policy_rule_select)
        self._rules_tree.bind('<Delete>', lambda event: self._policy_delete_selected())
        self._policy_rows: dict[str, dict] = {}

        # ── Справа: редактор правила ───────────────────────────────────────
        editor = tk.Frame(body, bg=CLR['bg2'], padx=14, pady=12,
                          highlightthickness=1, highlightbackground=CLR['border'])
        editor.grid(row=0, column=1, sticky='nsew')
        editor.columnconfigure(0, weight=1)

        tk.Label(editor, text='Правило', bg=CLR['bg2'], fg=CLR['fg'],
                 font=('Segoe UI', 10, 'bold')).grid(row=0, column=0, sticky='w')

        tk.Label(editor, text='Тип данных:', bg=CLR['bg2'], fg=CLR['fg_dim'],
                 font=('Segoe UI', 9)).grid(row=1, column=0, sticky='w', pady=(12, 2))
        self._policy_entity_var = tk.StringVar()
        self._policy_entity_combo = ttk.Combobox(
            editor,
            textvariable=self._policy_entity_var,
            values=self._policy_entity_values(),
            state='readonly',
            width=30,
        )
        self._policy_entity_combo.grid(row=2, column=0, sticky='ew')
        self._policy_entity_combo.bind('<<ComboboxSelected>>', self._on_policy_entity_change)

        self._policy_entity_hint_var = tk.StringVar(value='Выберите тип данных из списка')
        tk.Label(editor, textvariable=self._policy_entity_hint_var, bg=CLR['bg2'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 9), justify='left',
                 wraplength=360).grid(row=3, column=0, sticky='w', pady=(4, 0))

        tk.Label(editor, text='Что делать при находке:', bg=CLR['bg2'], fg=CLR['fg_dim'],
                 font=('Segoe UI', 9)).grid(row=4, column=0, sticky='w', pady=(14, 2))

        self._policy_action_var = tk.StringVar(value='mask')
        self._policy_action_buttons: dict[str, ttk.Button] = {}
        for row_index, (value, title, description) in enumerate(
            (
                ('mask', 'Маскировать', 'найденные данные заменяются на ***, файл остаётся доступен'),
                ('block', 'Блокировать', 'файл считается нарушением и блокируется'),
            ),
            start=5,
        ):
            line = tk.Frame(editor, bg=CLR['bg2'])
            line.grid(row=row_index, column=0, sticky='ew', pady=2)
            button = ttk.Button(line, text=title, width=14,
                                command=lambda action=value: self._policy_set_action(action))
            button.pack(side='left')
            tk.Label(line, text=description, bg=CLR['bg2'], fg=CLR['fg_dim'],
                     font=('Segoe UI', 9), justify='left', wraplength=250,
                     anchor='w').pack(side='left', padx=8)
            self._policy_action_buttons[value] = button

        tk.Label(editor, text='Допустимое число совпадений:', bg=CLR['bg2'], fg=CLR['fg_dim'],
                 font=('Segoe UI', 9)).grid(row=7, column=0, sticky='w', pady=(14, 2))

        self._policy_max_var = tk.StringVar(value='0')
        self._policy_max_spin = ttk.Spinbox(
            editor, from_=0, to=999, width=6,
            textvariable=self._policy_max_var,
            command=self._on_policy_max_change,
        )
        self._policy_max_spin.grid(row=8, column=0, sticky='w')

        self._policy_max_hint_var = tk.StringVar(value='')
        tk.Label(editor, textvariable=self._policy_max_hint_var, bg=CLR['bg2'],
                 fg=CLR['fg_dim'], font=('Segoe UI', 9), justify='left',
                 wraplength=360).grid(row=9, column=0, sticky='w', pady=(4, 0))

        buttons = tk.Frame(editor, bg=CLR['bg2'])
        buttons.grid(row=10, column=0, sticky='ew', pady=(16, 0))
        ttk.Button(buttons, text='Сохранить правило', style='Accent.TButton',
                   command=self._policy_save).pack(side='left')
        ttk.Button(buttons, text='Удалить', command=self._policy_delete_current).pack(
            side='left', padx=(8, 0)
        )
        ttk.Button(buttons, text='Значения по умолчанию',
                   command=self._policy_restore_defaults).pack(side='right')

        self._policy_message_var = tk.StringVar(value='')
        self._policy_message_label = tk.Label(
            editor, textvariable=self._policy_message_var, bg=CLR['bg2'],
            fg=CLR['fg_dim'], font=('Segoe UI', 9), justify='left', wraplength=360,
        )
        self._policy_message_label.grid(row=11, column=0, sticky='w', pady=(10, 0))

        self._on_policy_action_change()
        self._render_policy_rules()

    # ── Логика сканирования ────────────────────────────────────────────────

    def _browse_file(self):
        supported = ' '.join(f'*{e}' for e in sorted(self.file_reader.supported_extensions))
        filetypes = [('Поддерживаемые файлы', supported)]

        image_exts = ' '.join(f'*{e}' for e in sorted(self.file_reader.image_extensions))
        if self.file_reader.ocr_enabled and image_exts:
            filetypes.append(('Изображения (OCR)', image_exts))

        filetypes.append(('Все файлы', '*.*'))
        path = filedialog.askopenfilename(
            title='Выберите файл',
            filetypes=filetypes,
        )
        if path:
            self._path_var.set(path)

    def _toggle_ocr(self):
        """Включает/выключает распознавание текста на изображениях."""
        enabled = bool(self._ocr_var.get())
        self.file_reader.set_ocr_enabled(enabled)
        self._status_var.set(self._ocr_status_text() if enabled
                             else 'OCR выключен: изображения при сканировании пропускаются')

    def _browse_dir(self):
        path = filedialog.askdirectory(title='Выберите папку')
        if path:
            self._path_var.set(path)

    def _start_scan(self):
        path = os.path.expanduser(self._path_var.get().strip().strip('"'))
        if not path:
            messagebox.showwarning('DLP', 'Укажите путь к файлу или папке.')
            return
        if not os.path.exists(path):
            messagebox.showerror('DLP', f'Путь не найден:\n{path}')
            return
        if os.path.isfile(path) and not self.file_reader.is_supported(path):
            messagebox.showerror(
                'DLP',
                'Такой файл проверить нельзя.\n\n'
                'Поддерживаются документы и (при включённом OCR) изображения.\n'
                f'Тип файла: {os.path.splitext(path)[1] or "без расширения"}',
            )
            return
        if self._scanning:
            messagebox.showinfo('DLP', 'Сканирование уже выполняется')
            return

        self._path_var.set(path)
        self._clear_tree()
        self._scanning = True
        self._scan_cancel.clear()
        self._scan_total = 0
        self._scan_done_count = 0
        self._scan_queue = queue.Queue()
        self._scan_btn.state(['disabled'])
        self._cancel_btn.state(['!disabled'])
        self._progress.start(12)
        self._status_var.set('Сканирование…')
        self._summary_var.set('')
        self._progress_var.set('')

        self._current_scan_thread = threading.Thread(
            target=self._scan_worker,
            args=(
                path,
                bool(self._sanitize_var.get()),
                self._sanitized_root(),
                self._scan_queue,
            ),
            daemon=True
        )
        self._current_scan_thread.start()
        self.after(100, self._poll_scan_queue)

    def _cancel_scan(self):
        """Останавливает сканирование после текущего файла."""
        if not self._scanning:
            return
        self._scan_cancel.set()
        self._cancel_btn.state(['disabled'])
        self._status_var.set('Останавливаю сканирование…')

    def _scan_worker(self, path: str, sanitize: bool, sanitized_root: str, events: queue.Queue):
        """Выполняет сканирование в фоновом потоке через очередь событий."""
        try:
            if os.path.isfile(path):
                self._scan_single_file(path, sanitize, events)
            else:
                self._scan_directory(path, sanitize, sanitized_root, events)
        except Exception as exc:  # noqa: BLE001 - показываем пользователю, пишем в лог
            self.logger.exception('Ошибка сканирования %s', path)
            events.put(('error', f'Не удалось просканировать:\n{path}\n\n{exc}'))
        finally:
            events.put(('done',))

    def _scan_single_file(self, path: str, sanitize: bool, events: queue.Queue):
        result = self.engine.inspect_file(path)
        if sanitize and result.get('status') == 'VIOLATION':
            target = sanitized_path_for(path)
            self._write_sanitized(result, target)
        events.put(('result', result))

    def _scan_directory(
        self,
        directory: str,
        sanitize: bool,
        sanitized_root: str,
        events: queue.Queue,
    ):
        files = collect_files(
            directory,
            self.file_reader.supported_extensions,
            exclude_paths=[sanitized_root],
        )
        self._scan_total = len(files)
        events.put(('total', len(files)))

        if not files:
            events.put((
                'info',
                'Подходящих файлов не найдено: проверьте расширения и включён ли OCR',
            ))
            return

        if sanitize:
            os.makedirs(sanitized_root, exist_ok=True)

        for index, full_path in enumerate(files, 1):
            if self._scan_cancel.is_set():
                self.logger.info('Сканирование остановлено пользователем на %s из %s', index, files.__len__())
                break

            result = self.engine.inspect_file(full_path)

            if sanitize and result.get('status') == 'VIOLATION':
                relative = os.path.relpath(full_path, directory)
                safe_path = os.path.splitext(os.path.join(sanitized_root, relative))[0] + '.txt'
                self._write_sanitized(result, safe_path)

            events.put(('result', result))
            events.put(('progress', index, len(files)))

    def _write_sanitized(self, result: dict, target_path: str) -> None:
        try:
            result['sanitized_path'] = write_sanitized_copy(result, target_path)
        except OSError as exc:
            self.logger.error('Не удалось сохранить обезличенную копию %s: %s', target_path, exc)
            result['sanitized_error'] = str(exc)

    def _update_progress(self, done: int, total: int) -> None:
        self._scan_done_count = done
        self._progress_var.set(f'Обработано {done} из {total}')
        self._status_var.set(f'Сканирование… {done}/{total}')

    def _sanitized_root(self) -> str:
        """Абсолютный путь папки для обезличенных копий."""
        configured = self._sanitized_dir_var.get().strip().strip('"')
        if not configured:
            return self.settings.sanitized_dir
        path = os.path.expanduser(configured)
        if not os.path.isabs(path):
            path = os.path.join(os.path.dirname(self.settings.config_path), path)
        return os.path.normpath(path)

    def _poll_scan_queue(self) -> None:
        """Читает сообщения фонового сканирования в главном потоке."""
        events = self._scan_queue
        if events is None:
            return

        finished = False
        while True:
            try:
                message = events.get_nowait()
            except queue.Empty:
                break

            kind = message[0]
            if kind == 'result':
                self._add_result_row(message[1])
            elif kind == 'progress':
                self._update_progress(message[1], message[2])
            elif kind == 'total':
                self._progress_var.set(f'Найдено файлов: {message[1]}')
            elif kind == 'info':
                self._progress_var.set(message[1])
            elif kind == 'error':
                messagebox.showerror('Ошибка сканирования', message[1])
            elif kind == 'done':
                finished = True

        if finished:
            self._scan_queue = None
            self._scan_done()
        else:
            self.after(100, self._poll_scan_queue)

    def _add_result_row(self, result: dict):
        source = result.get('source', '')
        status = result.get('status', 'ERROR')
        violations = result.get('violations', [])
        policy_decision = result.get('policy_decision', {})

        tag = {'VIOLATION': 'violation', 'CLEAN': 'clean'}.get(status, 'error')

        status_icon = {'VIOLATION': '⚠', 'CLEAN': '✓', 'ERROR': '✕', 'EMPTY': '○'}.get(status, '?')
        policy_action = policy_decision.get('action', 'N/A')
        
        status_text = f"{status_icon} {status}"
        if policy_action != 'N/A' and policy_action != 'allow':
            status_text += f" [{policy_action}]"
        if (result.get('extraction') or {}).get('method') == 'ocr':
            status_text += ' [OCR]'

        display_name = os.path.basename(source) or source
        iid = self._tree.insert('', 'end',
            values=(display_name, status_text, '', '', ''),
            tags=(tag,),
            open=False,
        )
        self._results_by_iid[iid] = result
        self._parent_by_iid[iid] = iid

        text_for_lines = result.get('original_text') or result.get('sanitized_data') or ''

        if violations:
            for i, v in enumerate(violations):
                snippet = v.get('snippet', '')[:80].replace('\n', '↵')
                label = v.get('type', 'Unknown')
                line = self._line_number(text_for_lines, v.get('start', 0))
                pos = f'стр. {line}' if line else ''
                child_tag = ('child', 'alt') if i % 2 else ('child',)
                child = self._tree.insert(iid, 'end',
                    values=('', '', label, snippet, pos),
                    tags=child_tag,
                )
                self._parent_by_iid[child] = iid
        else:
            message = result.get('error') or 'Нарушений не обнаружено'
            child = self._tree.insert(iid, 'end',
                values=('', '', '—', message[:120], ''),
                tags=('child',),
            )
            self._parent_by_iid[child] = iid

        self._last_results.append(result)

    @staticmethod
    def _line_number(text: str, offset: int) -> int:
        if not text:
            return 0
        return text.count('\n', 0, max(0, offset)) + 1

    def _scan_done(self):
        self._scanning = False
        self._progress.stop()
        self._progress_var.set('')
        self._scan_btn.state(['!disabled'])
        self._cancel_btn.state(['disabled'])

        total = len(self._last_results)
        violations = sum(1 for r in self._last_results if r.get('status') == 'VIOLATION')
        clean = sum(1 for r in self._last_results if r.get('status') == 'CLEAN')
        errors = sum(1 for r in self._last_results if r.get('status') == 'ERROR')
        total_v = sum(len(r.get('violations', [])) for r in self._last_results)
        ocr_files = sum(
            1 for r in self._last_results
            if (r.get('extraction') or {}).get('method') == 'ocr'
        )

        parts = [f'Файлов: {total}']
        if violations:
            parts.append(f'нарушений: {violations} ({total_v} совпадений)')
        if clean:
            parts.append(f'чистых: {clean}')
        if errors:
            parts.append(f'ошибок: {errors}')
        if ocr_files:
            parts.append(f'через OCR: {ocr_files}')
        self._summary_var.set('  '.join(parts))
        if self._scan_cancel.is_set():
            self._status_var.set(f'Остановлено: обработано {total} файлов')
        else:
            self._status_var.set('Готово')

    # ── Детали выбранного файла ────────────────────────────────────────────

    def _result_for_iid(self, iid: str) -> Optional[dict]:
        parent = self._parent_by_iid.get(iid, iid)
        return self._results_by_iid.get(parent)

    def _on_tree_select(self, event=None):
        selection = self._tree.selection()
        result = self._result_for_iid(selection[0]) if selection else None
        self._selected_result = result
        self._update_details(result)

    def _update_details(self, result: Optional[dict]) -> None:
        for var in self._detail_vars:
            var.set('')

        if not result:
            self._detail_title_var.set('Выберите файл в списке')
            self._detail_info_var.set('')
            for button in (self._preview_btn, self._save_sanitized_btn, self._open_file_btn):
                button.state(['disabled'])
            return

        source = result.get('source', '')
        status = result.get('status', 'ERROR')
        extraction = result.get('extraction') or {}
        decision = result.get('policy_decision') or {}

        self._detail_title_var.set(os.path.basename(source) or source)
        method = 'OCR' if extraction.get('method') == 'ocr' else 'текстовый слой'
        if extraction.get('engine'):
            method += f" ({extraction['engine']})"
        info = f'{source}\n{status}'
        if decision.get('action'):
            info += f" · политика: {decision['action']}"
        info += f' · извлечение: {method}'
        if result.get('processing_time'):
            info += f" · {result['processing_time']:.2f} с"
        if result.get('sanitized_path'):
            info += f"\nобезличенная копия: {result['sanitized_path']}"
        if result.get('error'):
            info += f"\nошибка: {result['error']}"
        self._detail_info_var.set(info)

        text = result.get('original_text') or ''
        for var, violation in zip(self._detail_vars, result.get('violations') or []):
            start = max(0, violation.get('start', 0) - 30)
            end = violation.get('end', 0) + 30
            context = (text[start:end] or violation.get('snippet', '')).replace('\n', ' ')
            var.set(f"• {violation.get('type', '?')}: …{context}…")

        self._preview_btn.state(['!disabled'])
        can_save = status == 'VIOLATION' and bool(result.get('sanitized_data'))
        self._save_sanitized_btn.state(['!disabled'] if can_save else ['disabled'])
        can_open = os.path.isfile(source)
        self._open_file_btn.state(['!disabled'] if can_open else ['disabled'])

    def _on_tree_double_click(self, event=None):
        iid = self._tree.identify_row(event.y) if event is not None else ''
        if iid:
            result = self._result_for_iid(iid)
            if result:
                self._show_preview_window(result)
                return 'break'

    def _preview_selected(self):
        if self._selected_result:
            self._show_preview_window(self._selected_result)

    def _show_preview_window(self, result: dict) -> None:
        window = tk.Toplevel(self)
        window.title(f"Текст: {os.path.basename(result.get('source', ''))}")
        window.geometry('820x560')
        window.configure(bg=CLR['bg'])

        header = tk.Frame(window, bg=CLR['bg'], padx=12, pady=8)
        header.pack(fill='x')
        tk.Label(header, text=result.get('source', ''), bg=CLR['bg'], fg=CLR['fg_dim'],
                 font=('Segoe UI', 9), anchor='w', justify='left').pack(fill='x')

        controls = tk.Frame(window, bg=CLR['bg'], padx=12)
        controls.pack(fill='x')
        show_source = tk.BooleanVar(value=False)

        frame = tk.Frame(window, bg=CLR['bg'])
        frame.pack(fill='both', expand=True, padx=12, pady=(6, 12))

        text_widget = tk.Text(frame, wrap='word', bg=CLR['bg2'], fg=CLR['fg'],
                              insertbackground=CLR['fg'], relief='flat',
                              font=('Consolas', 10))
        scroll = ttk.Scrollbar(frame, orient='vertical', command=text_widget.yview)
        text_widget.configure(yscrollcommand=scroll.set)
        text_widget.pack(side='left', fill='both', expand=True)
        scroll.pack(side='right', fill='y')

        def fill() -> None:
            body = result.get('original_text') if show_source.get() else result.get('sanitized_data')
            text_widget.configure(state='normal')
            text_widget.delete('1.0', 'end')
            text_widget.insert('1.0', body or 'Текст не сохранился для этого результата.')
            text_widget.configure(state='disabled')

        ttk.Checkbutton(controls, text='Показать исходный текст (без маскирования)',
                        variable=show_source, command=fill).pack(side='left')
        ttk.Button(controls, text='Сохранить как…',
                   command=lambda: self._save_text_as(result, bool(show_source.get()))
                   ).pack(side='right')

        fill()
        text_widget.focus_set()

    def _save_text_as(self, result: dict, source_text: bool = False) -> None:
        body = result.get('original_text') if source_text else result.get('sanitized_data')
        if body is None:
            messagebox.showinfo('DLP', 'Для этого результата нет текста.')
            return

        default_name = os.path.basename(result.get('source', 'text')) or 'text'
        default_name = os.path.splitext(default_name)[0]
        suffix = '_original.txt' if source_text else '_sanitized.txt'
        path = filedialog.asksaveasfilename(
            defaultextension='.txt',
            filetypes=[('Текстовые файлы', '*.txt')],
            initialfile=f'{default_name}{suffix}',
        )
        if not path:
            return
        try:
            with open(path, 'w', encoding='utf-8') as file_obj:
                file_obj.write(body)
        except OSError as exc:
            messagebox.showerror('DLP', f'Не удалось сохранить файл:\n{exc}')
            return
        self._status_var.set(f'Сохранено: {path}')

    def _save_sanitized_selected(self) -> None:
        result = self._selected_result
        if not result:
            return
        self._save_text_as(result, source_text=False)

    def _open_selected_file(self) -> None:
        result = self._selected_result
        if not result:
            return
        source = result.get('source', '')
        if not os.path.isfile(source):
            messagebox.showinfo('DLP', 'Файл не найден на диске.')
            return
        try:
            os.startfile(source)  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror('DLP', f'Не удалось открыть файл:\n{exc}')

    def _clear_tree(self):
        for item in self._tree.get_children():
            self._tree.delete(item)
        self._last_results.clear()
        self._results_by_iid.clear()
        self._parent_by_iid.clear()
        self._update_details(None)

    def _export_csv(self):
        if not self._last_results:
            messagebox.showinfo('DLP', 'Нет данных для экспорта.')
            return
        path = filedialog.asksaveasfilename(
            defaultextension='.csv',
            filetypes=[('CSV файлы', '*.csv')],
            initialfile=f'dlp_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv',
        )
        if not path:
            return
        import csv
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Файл', 'Статус', 'Тип', 'Фрагмент', 'Строка',
                             'Действие политики', 'Извлечение текста',
                             'Обезличенная копия'])
            for r in self._last_results:
                policy_action = r.get('policy_decision', {}).get('action', 'N/A')
                extraction = r.get('extraction') or {}
                if extraction.get('method') == 'ocr':
                    engine = OCR_ENGINE_LABELS.get(extraction.get('engine', ''), extraction.get('engine', ''))
                    extraction_label = f'OCR ({engine})' if engine else 'OCR'
                else:
                    extraction_label = 'текстовый слой'
                sanitized_path = r.get('sanitized_path', '')
                if not r.get('violations'):
                    writer.writerow([r.get('source'), r.get('status'), '', '', '',
                                     policy_action, extraction_label, sanitized_path])
                else:
                    text = r.get('original_text') or ''
                    for v in r['violations']:
                        writer.writerow([
                            r.get('source'), r.get('status'),
                            v.get('type', 'Unknown'), v.get('snippet', ''),
                            self._line_number(text, v.get('start', 0)),
                            policy_action, extraction_label, sanitized_path,
                        ])
        messagebox.showinfo('DLP', f'Отчёт сохранён:\n{path}')

    def _export_sanitized_file(self):
        """Экспорт обезличенной версии выбранного файла."""
        result = self._selected_result
        if not result:
            messagebox.showinfo('DLP', 'Выберите файл в списке результатов.')
            return

        if result.get('status') != 'VIOLATION' or not result.get('sanitized_data'):
            messagebox.showinfo('DLP', 'Для этого файла нет обезличенной версии.')
            return

        self._save_text_as(result, source_text=False)

    # ── Логика статистики ───────────────────────────────────────────────────

    def _refresh_stats(self):
        if not self._admin_ready():
            return

        try:
            days = int(self._days_var.get())
        except ValueError:
            messagebox.showwarning('DLP', 'Введите целое число дней.')
            return

        try:
            stats = self.admin_service.get_statistics(days)
            detail_map = {d['status']: d for d in stats.get('details', [])}

            for key, (count_lbl, avg_lbl) in self._stat_cards.items():
                detail = detail_map.get(key)
                count_lbl.config(text=str(detail['count']) if detail else '0')
                avg_lbl.config(
                    text=(f"среднее нарушений: {detail['avg_violations']:.2f}"
                          if detail and detail.get('avg_violations')
                          else "среднее нарушений: 0")
                )

            self._total_lbl.config(
                text=f'Всего проверок за {days} дней: {stats.get("total", 0)}'
            )

            self._history_all = self.admin_service.get_events(limit=500)
            self._render_history()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror('Ошибка', f'Не удалось получить статистику:\n{exc}')

    def _render_history(self):
        for item in self._history_tree.get_children():
            self._history_tree.delete(item)

        self._history_computers.clear()
        self._history_ids.clear()

        selected_status = HISTORY_FILTERS.get(self._history_filter_var.get())
        needle = self._history_search_var.get().strip().lower()

        shown = 0
        for inspection in self._history_all:
            if selected_status and inspection.get('status') != selected_status:
                continue

            haystack = ' '.join(
                str(inspection.get(field, ''))
                for field in ('source', 'violation_types', 'violation_message',
                              'policy_action', 'status', 'computer_name', 'user_name')
            ).lower()
            if needle and needle not in haystack:
                continue

            source = inspection.get('source', '')
            source_display = (
                os.path.basename(source)
                if not source.startswith(('clipboard:', 'usb:'))
                else source
            )
            policy_action = inspection.get('policy_action', 'N/A')
            values = (
                inspection.get('timestamp', '')[:16].replace('T', ' '),
                inspection.get('violation_types') or inspection.get('status', 'UNKNOWN'),
                f"{inspection.get('computer_name', '')} / {inspection.get('user_name', '')}".strip(' /'),
                source_display,
                inspection.get('violation_message', ''),
                policy_action,
                'Разблокировать' if policy_action == 'block' else '',
            )

            iid = self._history_tree.insert('', 'end', values=values)
            self._history_computers[iid] = inspection.get('computer_name', '')
            if inspection.get('id') is not None:
                self._history_ids[iid] = int(inspection['id'])
            shown += 1

        total = len(self._history_all)
        self._history_count_var.set(f'показано: {shown} из {total}')

    def _delete_selected_inspections(self):
        if not self._ensure_admin_access():
            return

        selection = self._history_tree.selection()
        ids = [self._history_ids[iid] for iid in selection if iid in self._history_ids]
        if not ids:
            messagebox.showinfo('DLP', 'Выберите записи для удаления (можно несколько).')
            return

        if not messagebox.askyesno(
            'Удаление записей',
            f'Удалить выбранные записи: {len(ids)}?\n\nДействие необратимо.',
        ):
            return

        try:
            removed = self.admin_service.delete_inspections(ids)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror('Ошибка', f'Не удалось удалить записи:\n{exc}')
            return

        self._status_var.set(f'Удалено записей: {removed}')
        self._refresh_stats()

    def _delete_all_inspections(self):
        if not self._ensure_admin_access():
            return

        total = len(self._history_all) or len(self._history_ids)
        if not total:
            messagebox.showinfo('DLP', 'История и так пуста.')
            return

        if not messagebox.askyesno(
            'Очистка истории',
            f'Удалить ВСЕ записи проверок ({total})?\n\n'
            'Обезличенные копии файлов останутся на диске. Действие необратимо.',
        ):
            return

        try:
            removed = self.admin_service.delete_all_inspections()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror('Ошибка', f'Не удалось очистить историю:\n{exc}')
            return

        self._status_var.set(f'История очищена, удалено записей: {removed}')
        self._refresh_stats()

    def _delete_old_inspections(self):
        if not self._ensure_admin_access():
            return

        try:
            days = int(self._days_var.get())
        except ValueError:
            messagebox.showwarning('DLP', 'Введите целое число дней.')
            return
        if days < 0:
            messagebox.showwarning('DLP', 'Число дней не может быть отрицательным.')
            return

        if not messagebox.askyesno(
            'Удаление старых записей',
            f'Удалить записи старше {days} дней?\n\nДействие необратимо.',
        ):
            return

        try:
            removed = self.admin_service.delete_old_records(days)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror('Ошибка', f'Не удалось удалить старые записи:\n{exc}')
            return

        self._status_var.set(f'Удалено записей старше {days} дней: {removed}')
        self._refresh_stats()

    # ── Логика политик ─────────────────────────────────────────────────────

    def _on_history_click(self, event):
        region = self._history_tree.identify('region', event.x, event.y)
        if region != 'cell':
            return

        column = self._history_tree.identify_column(event.x)
        row_id = self._history_tree.identify_row(event.y)
        if not row_id or column != '#7':
            return

        values = self._history_tree.item(row_id, 'values')
        if not values or values[6] != 'Разблокировать':
            return

        computer_name = self._history_computers.get(row_id)
        if not computer_name:
            messagebox.showwarning('DLP', 'Не удалось определить компьютер для разблокировки.')
            return

        self.block_state.unblock_computer(computer_name)
        self._history_tree.set(row_id, 'unblock', 'Разблокировано')
        self._status_var.set(f'Компьютер разблокирован: {computer_name}')

    def _refresh_policy_rules(self):
        """Обновляет таблицу правил."""
        if not self._admin_ready():
            return

        self._render_policy_rules()

    def _policy_entity_values(self) -> tuple[str, ...]:
        entities = set(TYPE_COLORS) - {'DEFAULT'}
        entities.update(self.engine.policy.rules.keys())
        entities.update(self.engine.operators.keys())
        for pattern in self.engine.config.get('custom_patterns', []):
            entity = pattern.get('entity')
            if entity:
                entities.add(entity)
        entities.discard('DEFAULT')
        return tuple(sorted(entities))

    def _policy_entity_description(self, entity: str) -> str:
        if entity in ENTITY_DESCRIPTIONS:
            return ENTITY_DESCRIPTIONS[entity]
        for pattern in self.engine.config.get('custom_patterns', []):
            if pattern.get('entity') == entity:
                return f"свой шаблон «{pattern.get('name', entity)}»"
        return 'тип не описан в конфиге, маскирование по умолчанию'

    def _policy_defaults(self) -> dict[str, tuple[int, str]]:
        """Возвращает правила по умолчанию."""
        defaults = default_config()
        rules = defaults.get('policy_rules', {})
        actions = defaults.get('policy_actions', {})
        return {entity: (rule, actions.get(entity, 'mask')) for entity, rule in rules.items()}

    def _render_policy_rules(self):
        for item in self._rules_tree.get_children():
            self._rules_tree.delete(item)

        self._policy_rows.clear()
        needle = self._policy_search_var.get().strip().lower()

        for entity in self._policy_entity_values():
            description = self._policy_entity_description(entity)
            if needle and needle not in entity.lower() and needle not in description.lower():
                continue

            rule = self.engine.policy.get_rule(entity)
            if rule is None:
                values = (entity, description, '—', 'нет правила')
                tag = 'unconfigured'
            else:
                values = (entity, description, rule,
                          POLICY_ACTION_LABELS.get(self.engine.policy.get_action(entity), '?'))
                tag = 'configured'

            iid = self._rules_tree.insert('', 'end', values=values, tags=(tag,))
            self._policy_rows[iid] = {'entity': entity, 'rule': rule}

    def _on_policy_rule_select(self, event=None):
        selection = self._rules_tree.selection()
        if not selection:
            return
        row = self._policy_rows.get(selection[0])
        if row:
            self._policy_load_rule(row['entity'])

    def _policy_load_rule(self, entity: str):
        rule = self.engine.policy.get_rule(entity)
        action = self.engine.policy.get_action(entity) if rule is not None else 'mask'

        self._policy_entity_var.set(entity)
        self._policy_action_var.set(action)
        self._policy_max_var.set(str(rule if rule is not None else 0))
        self._policy_update_editor_state()
        self._set_policy_message('')

    def _on_policy_entity_change(self, event=None):
        entity = self._policy_entity_var.get()
        self._policy_load_rule(entity)

    def _policy_set_action(self, action: str):
        self._policy_action_var.set(action)
        self._on_policy_action_change()

    def _on_policy_action_change(self):
        if self._policy_action_var.get() == 'block':
            self._policy_max_var.set('0')
        self._policy_update_editor_state()

    def _on_policy_max_change(self):
        self._policy_update_editor_state(keep_message=True)

    def _policy_update_editor_state(self, keep_message: bool = False):
        entity = self._policy_entity_var.get().strip()
        action = self._policy_action_var.get()

        self._policy_entity_hint_var.set(
            self._policy_entity_description(entity) if entity else 'Выберите тип данных из списка'
        )

        for value, button in getattr(self, '_policy_action_buttons', {}).items():
            button.configure(style='Accent.TButton' if value == action else 'TButton')

        if action == 'block':
            self._policy_max_spin.state(['disabled'])
            self._policy_max_var.set('0')
            self._policy_max_hint_var.set(
                'При блокировке допуск не нужен: срабатывает при первом же совпадении.'
            )
        else:
            self._policy_max_spin.state(['!disabled'])
            try:
                allowed = max(0, int(self._policy_max_var.get().strip() or 0))
            except ValueError:
                allowed = 0
            self._policy_max_hint_var.set(
                f'До {allowed} совпадений нарушение не фиксируется; '
                f'{allowed + 1} и больше — данные маскируются в файле.'
            )

        if not keep_message:
            self._set_policy_message('')

    def _set_policy_message(self, text: str, error: bool = False):
        self._policy_message_var.set(text)
        self._policy_message_label.config(fg=CLR['red'] if error else CLR['green'])

    def _policy_new_rule(self):
        self._policy_entity_var.set('')
        self._policy_action_var.set('mask')
        self._policy_max_var.set('0')
        self._policy_update_editor_state()
        self._set_policy_message('Выберите тип данных и нажмите «Сохранить правило»')
        self._policy_entity_combo.focus_set()

    def _policy_save(self):
        if not self._ensure_admin_access():
            return

        entity = self._policy_entity_var.get().strip().upper()
        if not entity:
            self._set_policy_message('Сначала выберите тип данных', error=True)
            return
        if entity not in self._policy_entity_values():
            self._set_policy_message(
                'Неизвестный тип данных. Выберите из списка — свои типы добавляются '
                'через custom_patterns в dlp_config.yaml',
                error=True,
            )
            return

        action = self._policy_action_var.get()
        if action not in POLICY_ACTION_LABELS:
            self._set_policy_message('Выберите действие политики', error=True)
            return

        try:
            allowed = int(self._policy_max_var.get().strip() or 0)
        except ValueError:
            self._set_policy_message('Допуск должен быть целым числом', error=True)
            return
        if allowed < 0:
            self._set_policy_message('Допуск не может быть отрицательным', error=True)
            return
        if action == 'block':
            allowed = 0

        self.engine.policy.add_rule(entity, allowed, action)
        if not self._save_policy_rules():
            self._set_policy_message('Не удалось сохранить правило в файл конфигурации', error=True)
            return

        self._render_policy_rules()
        self._select_policy_row(entity)
        self._policy_update_editor_state()
        self._set_policy_message(
            f'Сохранено: {entity} — {POLICY_ACTION_LABELS[action].lower()}, допуск {allowed}'
        )
        self._status_var.set(f'Правило сохранено: {entity}')

    def _select_policy_row(self, entity: str) -> None:
        for iid, row in self._policy_rows.items():
            if row['entity'] == entity:
                self._rules_tree.selection_set(iid)
                self._rules_tree.see(iid)
                return

    def _policy_delete_selected(self):
        selection = self._rules_tree.selection()
        if not selection:
            messagebox.showinfo('DLP', 'Выберите правило в списке.')
            return
        row = self._policy_rows.get(selection[0])
        if row:
            self._policy_delete_entity(row['entity'])

    def _policy_delete_current(self):
        entity = self._policy_entity_var.get().strip().upper()
        if not entity:
            self._set_policy_message('Сначала выберите тип данных', error=True)
            return
        self._policy_delete_entity(entity)

    def _policy_delete_entity(self, entity: str):
        if not self._ensure_admin_access():
            return

        if self.engine.policy.get_rule(entity) is None:
            self._set_policy_message(f'У типа {entity} нет правила', error=True)
            return

        if not messagebox.askyesno(
            'Удаление правила',
            f'Удалить правило для {entity}?\n\n'
            'Данные этого типа будут находиться, но политика на них не сработает.',
        ):
            return

        self.engine.policy.remove_rule(entity)
        if not self._save_policy_rules():
            self._set_policy_message('Не удалось сохранить изменение конфигурации', error=True)
            return

        self._render_policy_rules()
        self._policy_entity_var.set(entity)
        self._policy_action_var.set('mask')
        self._policy_max_var.set('0')
        self._policy_update_editor_state()
        self._set_policy_message(f'Правило удалено: {entity}')
        self._status_var.set(f'Правило удалено: {entity}')

    def _policy_restore_defaults(self):
        entity = self._policy_entity_var.get().strip().upper()
        if not entity:
            self._set_policy_message('Сначала выберите тип данных', error=True)
            return

        defaults = self._policy_defaults()
        if entity not in defaults:
            self._set_policy_message(
                f'Для {entity} нет значения по умолчанию — задайте его вручную', error=True
            )
            return

        rule, action = defaults[entity]
        self._policy_action_var.set(action)
        self._policy_max_var.set(str(0 if action == 'block' else rule))
        self._policy_update_editor_state()
        self._set_policy_message(
            f'Подставлены значения по умолчанию: {POLICY_ACTION_LABELS[action].lower()}, '
            f'допуск {0 if action == "block" else rule}. Нажмите «Сохранить правило».'
        )

    def _policy_reset_all(self):
        if not self._ensure_admin_access():
            return

        if not messagebox.askyesno(
            'Сброс правил',
            'Вернуть ВСЕ правила политики к значениям по умолчанию?\n\n'
            'Ваши ручные изменения будут потеряны.',
        ):
            return

        defaults = self._policy_defaults()
        self.engine.policy.rules = {entity: rule for entity, (rule, _) in defaults.items()}
        self.engine.policy.import_actions({entity: action for entity, (_, action) in defaults.items()})

        if not self._save_policy_rules():
            self._set_policy_message('Не удалось сохранить конфигурацию', error=True)
            return

        self._render_policy_rules()
        self._set_policy_message(f'Все правила сброшены к значениям по умолчанию ({len(defaults)})')
        self._status_var.set('Правила политики сброшены к умолчаниям')

    def _save_policy_rules(self) -> bool:
        try:
            self.engine.save_config()
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror('DLP', f'Не удалось сохранить политики:\n{exc}')
            return False
        return True

    # ── Общие методы ───────────────────────────────────────────────────────

    def _ensure_admin_access(self) -> bool:
        if self.admin_service.is_authenticated:
            return True

        username = simpledialog.askstring('Админ-доступ', 'Логин администратора:', parent=self)
        if username is None:
            return False

        password = simpledialog.askstring('Админ-доступ', 'Пароль администратора:', parent=self, show='*')
        if password is None:
            return False

        if self.admin_service.login(username, password):
            if hasattr(self, '_status_var'):
                self._status_var.set('Админ-доступ открыт')
            return True

        messagebox.showerror('Админ-доступ', 'Неверный логин или пароль.')
        return False

    def _admin_ready(self) -> bool:
        """Проверяет вход без диалога и подсказывает в строке состояния."""
        if self.admin_service.is_authenticated:
            return True

        self._status_var.set(
            'Требуется вход администратора — нажмите «Войти как администратор»'
        )
        self._total_lbl.config(text='Требуется вход администратора для просмотра статистики')
        return False

    def _login_admin(self):
        if self.admin_service.is_authenticated:
            self._status_var.set('Админ-доступ уже открыт')
            return

        if not self._ensure_admin_access():
            return

        self._refresh_stats()
        self._refresh_policy_rules()
        self._status_var.set('Админ-доступ открыт')

    # ── Состояние интерфейса между запусками ───────────────────────────────

    def _load_gui_state(self) -> dict:
        try:
            with open(self.settings.gui_state_path, 'r', encoding='utf-8') as file_obj:
                data = json.load(file_obj)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            self.logger.warning('Не удалось прочитать состояние интерфейса', exc_info=True)
            return {}
        return data if isinstance(data, dict) else {}

    def _apply_gui_state(self) -> None:
        state = self._load_gui_state()
        if not state:
            return

        last_path = state.get('last_path')
        if last_path and os.path.exists(last_path):
            self._path_var.set(last_path)

        sanitized_dir = state.get('sanitized_dir')
        if sanitized_dir:
            self._sanitized_dir_var.set(sanitized_dir)

        if 'sanitize' in state:
            self._sanitize_var.set(bool(state['sanitize']))

        if 'ocr_enabled' in state:
            enabled = bool(state['ocr_enabled'])
            self._ocr_var.set(enabled)
            self.file_reader.set_ocr_enabled(enabled)
            self._status_var.set(self._ocr_status_text())

        if state.get('days'):
            self._days_var.set(str(state['days']))

        geometry = state.get('geometry')
        if geometry:
            try:
                self.geometry(geometry)
            except tk.TclError:
                pass

    def _save_gui_state(self) -> None:
        state = {
            'last_path': self._path_var.get().strip(),
            'sanitized_dir': self._sanitized_dir_var.get().strip(),
            'sanitize': bool(self._sanitize_var.get()),
            'ocr_enabled': bool(self._ocr_var.get()),
            'days': self._days_var.get().strip(),
            'geometry': self.geometry(),
        }
        with open(self.settings.gui_state_path, 'w', encoding='utf-8') as file_obj:
            json.dump(state, file_obj, ensure_ascii=False, indent=2)

    def _on_tab_change(self, nb):
        current = nb.index('current')
        if current == 1:
            self._refresh_stats()
        elif current == 2:
            self._refresh_policy_rules()

    def _on_close(self):
        if self._scanning:
            if not messagebox.askyesno('DLP', 'Сканирование выполняется. Прервать и выйти?'):
                return
            self._scan_cancel.set()
            thread = self._current_scan_thread
            if thread and thread.is_alive():
                thread.join(timeout=5)

        try:
            self._save_gui_state()
        except OSError:
            self.logger.warning('Не удалось сохранить состояние интерфейса', exc_info=True)

        try:
            self.engine.close()
        except Exception:  # noqa: BLE001 - при закрытии важнее не упасть
            self.logger.exception('Ошибка при закрытии программы')

        self.destroy()


# ── Точка входа ────────────────────────────────────────────────────────────

if __name__ == '__main__':
    app = App()
    app.mainloop()

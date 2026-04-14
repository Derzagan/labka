"""
Лабораторная работа №13 — Задание 1
Анализ логов и выявление аномалий (простой SIEM)
"""

import re
import sys
import os
from collections import Counter
from datetime import datetime

# ───────────────────────── ANSI-цвета ───────────────────────────────────────────────────

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    GREEN   = "\033[92m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    WHITE   = "\033[97m"
    DIM     = "\033[2m"

def colored(text, *codes):
    return "".join(codes) + text + C.RESET

# ───────────────────────── 8 ПРАВИЛ ОБНАРУЖЕНИЯ ─────────────────────────────────────────

RULES = {
    "bruteforce": {
        "pattern": re.compile(
            r"failed password|authentication failure|invalid password|"
            r"failed login|invalid user|login failed",
            re.IGNORECASE
        ),
        "label": "Brute-force атака",
        "color": C.RED,
    },
    "sql_injection": {
        "pattern": re.compile(
            r"SELECT\b.*\bFROM\b|UNION\b.*SELECT|\bOR\b\s+1=1|--|';\s*|"
            r"DROP\s+TABLE|\bINSERT\b.*\bINTO\b|xp_cmdshell",
            re.IGNORECASE
        ),
        "label": "SQL-инъекция",
        "color": C.MAGENTA,
    },
    "scanning": {
        "pattern": re.compile(
            r"GET /[^\s]{20,}|POST /[^\s]{20,}|HEAD /|"
            r"PROPFIND|OPTIONS \*|\.env|\.git/|wp-admin|phpmyadmin",
            re.IGNORECASE
        ),
        "label": "Сканирование страниц/портов",
        "color": C.YELLOW,
    },
    "root_login": {
        "pattern": re.compile(
            r"Accepted.*root|root.*Accepted|login.*root|"
            r"Accepted.*admin|session opened for user root",
            re.IGNORECASE
        ),
        "label": "Вход под root/admin",
        "color": C.RED,
    },
    "suspicious_ua": {
        "pattern": re.compile(
            r"curl/|wget/|nikto|sqlmap|python-requests|"
            r"masscan|nmap|zgrab|hydra|dirbuster|gobuster",
            re.IGNORECASE
        ),
        "label": "Подозрительный User-Agent",
        "color": C.YELLOW,
    },
    "off_hours": {
        "pattern": re.compile(
            r"\b(0[0-5]:\d{2}:\d{2}|2[2-3]:\d{2}:\d{2})\b"
        ),
        "label": "Активность в нерабочее время (22:00-05:59)",
        "color": C.CYAN,
    },
    "privilege_escalation": {
        "pattern": re.compile(
            r"sudo\s|su\s+-|privilege escalation|"
            r"chmod\s+[0-7]*7[0-7]{2}|chown root|passwd root",
            re.IGNORECASE
        ),
        "label": "Повышение привилегий",
        "color": C.MAGENTA,
    },
    "data_exfiltration": {
        "pattern": re.compile(
            r"POST.*password|token.*command|"
            r"base64|/dev/tcp|nc -e|reverse shell|"
            r"wget.*http.*\.sh|curl.*http.*\.sh",
            re.IGNORECASE
        ),
        "label": "Возможная утечка данных / reverse shell",
        "color": C.RED,
    },
}

# ───────────────────────── УРОВНИ РИСКА ─────────────────────────────────────────────────

RISK_CONFIG = [
    (
        lambda c: c.get("root_login", 0) > 0 or c.get("data_exfiltration", 0) > 0
                  or c.get("bruteforce", 0) >= 15,
        "CRITICAL", C.RED
    ),
    (
        lambda c: sum(c.values()) >= 10 or c.get("bruteforce", 0) >= 5,
        "HIGH", C.YELLOW
    ),
    (
        lambda c: sum(c.values()) >= 4,
        "MEDIUM", C.CYAN
    ),
    (
        lambda c: True,
        "LOW", C.GREEN
    ),
]

def get_risk(incidents: Counter):
    for condition, label, color in RISK_CONFIG:
        if condition(incidents):
            return label, color
    return "LOW", C.GREEN

# ───────────────────────── МЕНЮ ВЫБОРА ФАЙЛА ────────────────────────────────────────────

def find_log_files(directory: str = ".") -> list:
    logs = [
        f for f in os.listdir(directory)
        if f.endswith(".log") and os.path.isfile(os.path.join(directory, f))
    ]
    return sorted(logs)

def print_banner():
    border = colored("=" * 62, C.BLUE, C.BOLD)
    print(f"\n{border}")
    print(colored("   SIMPLE SIEM -- АНАЛИЗАТОР ЛОГОВ БЕЗОПАСНОСТИ", C.CYAN, C.BOLD))
    print(border)

def select_log_file() -> str:
    print_banner()

    while True:
        print(colored("\n  Выберите способ задать лог-файл:\n", C.WHITE, C.BOLD))
        print(colored("  [1]", C.CYAN, C.BOLD) + "  Выбрать из найденных .log файлов")
        print(colored("  [2]", C.CYAN, C.BOLD) + "  Ввести путь к файлу вручную")
        print(colored("  [0]", C.RED,  C.BOLD) + "  Выход\n")

        choice = input(colored("  Ваш выбор: ", C.WHITE, C.BOLD)).strip()

        if choice == "0":
            print(colored("\n  До свидания!\n", C.DIM))
            sys.exit(0)

        elif choice == "1":
            log_files = find_log_files(".")
            if not log_files:
                print(colored("\n  Предупреждение: В текущей папке нет .log файлов.", C.YELLOW))
                continue

            print(colored("\n  Найденные лог-файлы:\n", C.WHITE, C.BOLD))
            for i, name in enumerate(log_files, 1):
                size = os.path.getsize(name)
                size_str = f"{size} байт" if size < 1024 else f"{size // 1024} КБ"
                print(
                    colored(f"  [{i}]", C.CYAN, C.BOLD) +
                    f"  {name:<30}" +
                    colored(f"({size_str})", C.DIM)
                )
            print(colored("\n  [0]", C.RED, C.BOLD) + "  Назад\n")

            sel = input(colored("  Номер файла: ", C.WHITE, C.BOLD)).strip()
            if sel == "0":
                continue
            if sel.isdigit() and 1 <= int(sel) <= len(log_files):
                return log_files[int(sel) - 1]
            else:
                print(colored("\n  Ошибка: Неверный номер. Попробуйте снова.", C.RED))

        elif choice == "2":
            path = input(colored("\n  Введите путь к файлу: ", C.WHITE, C.BOLD)).strip()
            if os.path.isfile(path):
                return path
            else:
                print(colored(f"\n  Ошибка: Файл '{path}' не найден.", C.RED))

        else:
            print(colored("\n  Ошибка: Введите 0, 1 или 2.", C.RED))

# ───────────────────────── АНАЛИЗ ФАЙЛА ЛОГА ────────────────────────────────────────────

def analyze_log(filename: str):
    try:
        with open(filename, encoding="utf-8", errors="ignore") as f:
            logs = f.readlines()
    except FileNotFoundError:
        print(colored(f"\nОшибка: Файл '{filename}' не найден!", C.RED, C.BOLD))
        sys.exit(1)

    incidents = Counter()
    matched_lines = {key: [] for key in RULES}

    for line in logs:
        for rule_key, rule in RULES.items():
            if rule["pattern"].search(line):
                incidents[rule_key] += 1
                matched_lines[rule_key].append(line.rstrip())

    risk_label, risk_color = get_risk(incidents)
    total_events = sum(incidents.values())
    now = datetime.now()

    # ── Цветной вывод в терминал ──────────────────────────────────────────────────────

    border = colored("=" * 62, C.BLUE, C.BOLD)
    print(f"\n{border}")
    print(colored("    АНАЛИЗ ЛОГОВ И ВЫЯВЛЕНИЕ АНОМАЛИЙ", C.CYAN, C.BOLD))
    print(border)
    print(colored("  Файл:             ", C.WHITE) + colored(filename, C.BOLD))
    print(colored("  Дата анализа:     ", C.WHITE) + colored(now.strftime("%Y-%m-%d %H:%M:%S"), C.DIM))
    print(colored("  Строк в файле:    ", C.WHITE) + colored(str(len(logs)), C.DIM))
    print(colored("  Всего событий:    ", C.WHITE) + colored(str(total_events), C.BOLD))
    print(colored("  Уровень риска:    ", C.WHITE) +
          colored(f" {risk_label} ", risk_color, C.BOLD))
    print()

    if not incidents:
        print(colored("  Подозрительных событий не обнаружено.", C.GREEN))
    else:
        print(colored("  ОБНАРУЖЕННЫЕ ИНЦИДЕНТЫ:", C.WHITE, C.BOLD))
        print(colored("  " + "-" * 58, C.DIM))
        for rule_key, count in sorted(incidents.items(), key=lambda x: -x[1]):
            rule = RULES[rule_key]
            icon = "[!]" if rule["color"] == C.RED else (
                   "[?]" if rule["color"] == C.YELLOW else (
                   "[i]" if rule["color"] == C.CYAN else "[*]"))
            bar = "#" * min(count, 30)
            print(
                colored(f"  {icon} {rule['label']:<42}", rule["color"]) +
                colored(f" {count:>4} событий  ", C.WHITE, C.BOLD) +
                colored(bar, rule["color"], C.DIM)
            )

        print()
        print(colored("  ПРИМЕРЫ ПОДОЗРИТЕЛЬНЫХ СТРОК:", C.WHITE, C.BOLD))
        print(colored("  " + "-" * 58, C.DIM))
        for rule_key, lines in matched_lines.items():
            if lines:
                rule = RULES[rule_key]
                print(colored(f"\n  [{rule['label']}]", rule["color"], C.BOLD))
                for sample in lines[:2]:
                    print(colored("    > ", C.DIM) + colored(sample[:100], C.DIM))

    print(f"\n{border}")

    # ── Сохранение отчёта ─────────────────────────────────────────────────────────────

    report_name = f"security_alert_report_{now:%Y-%m-%d_%H-%M}.txt"
    with open(report_name, "w", encoding="utf-8") as rpt:
        rpt.write("=" * 62 + "\n")
        rpt.write("    ОТЧЁТ ПО АНАЛИЗУ ЛОГОВ — SIMPLE SIEM\n")
        rpt.write("=" * 62 + "\n\n")
        rpt.write(f"Файл:             {filename}\n")
        rpt.write(f"Дата анализа:     {now:%Y-%m-%d %H:%M:%S}\n")
        rpt.write(f"Строк в файле:    {len(logs)}\n")
        rpt.write(f"Всего событий:    {total_events}\n")
        rpt.write(f"Уровень риска:    {risk_label}\n\n")
        if incidents:
            rpt.write("ОБНАРУЖЕННЫЕ ИНЦИДЕНТЫ:\n")
            rpt.write("-" * 62 + "\n")
            for rule_key, count in sorted(incidents.items(), key=lambda x: -x[1]):
                label = RULES[rule_key]["label"]
                rpt.write(f"  {label:<42} -> {count} событий\n")
            rpt.write("\nПРИМЕРЫ ПОДОЗРИТЕЛЬНЫХ СТРОК:\n")
            rpt.write("-" * 62 + "\n")
            for rule_key, lines in matched_lines.items():
                if lines:
                    rpt.write(f"\n[{RULES[rule_key]['label']}]\n")
                    for sample in lines[:3]:
                        rpt.write(f"  > {sample[:120]}\n")
        else:
            rpt.write("Подозрительных событий не обнаружено.\n")
        rpt.write("\n" + "=" * 62 + "\n")
        rpt.write(f"Отчёт сформирован: {now:%Y-%m-%d %H:%M:%S}\n")

    print(colored(f"\n  Отчёт сохранён: {report_name}\n", C.GREEN, C.BOLD))

    # ── Анализировать ещё один файл? ──────────────────────────────────────────────────
    print()
    again = input(colored("  Проанализировать другой файл? [y/n]: ", C.CYAN, C.BOLD)).strip().lower()
    if again in ("y", "д", "yes", "да"):
        main()

# ───────────────────────── ТОЧКА ВХОДА ──────────────────────────────────────────────────

def main():
    if len(sys.argv) > 1:
        target = sys.argv[1]
        if not os.path.isfile(target):
            print(colored(f"\nОшибка: Файл '{target}' не найден!", C.RED, C.BOLD))
            sys.exit(1)
    else:
        target = select_log_file()

    analyze_log(target)

if __name__ == "__main__":
    main()
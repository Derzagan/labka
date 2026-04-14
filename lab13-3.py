#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║       МОНИТОРИНГ И ДАШБОРД РИСКОВ                            ║
║       Risk Dashboard v1.0                                    ║
║       task3_risk_dashboard.py                                ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import os
import sys
from datetime import datetime

# ─── ANSI Цвета ───────────────────────────────────────────────

class C:
    RESET    = "\033[0m"
    BOLD     = "\033[1m"
    DIM      = "\033[2m"
    ITALIC   = "\033[3m"

    RED      = "\033[31m"
    GREEN    = "\033[32m"
    YELLOW   = "\033[33m"
    BLUE     = "\033[34m"
    MAGENTA  = "\033[35m"
    CYAN     = "\033[36m"
    WHITE    = "\033[37m"

    BRED     = "\033[91m"
    BGREEN   = "\033[92m"
    BYELLOW  = "\033[93m"
    BBLUE    = "\033[94m"
    BMAGENTA = "\033[95m"
    BCYAN    = "\033[96m"
    BWHITE   = "\033[97m"
    BORANGE  = "\033[38;5;214m"  # оранжевый (256-color)

    BG_RED   = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_BRED  = "\033[101m"

def clr(text, *codes):
    return "".join(codes) + str(text) + C.RESET

def risk_color(level):
    """Вернуть цветовой код для уровня риска"""
    return {
        "CRITICAL": (C.BG_BRED, C.BWHITE, C.BOLD),
        "HIGH":     (C.BORANGE, C.BOLD),
        "MEDIUM":   (C.BYELLOW,),
        "LOW":      (C.BGREEN,),
    }.get(level.upper(), (C.WHITE,))

def clr_risk(level):
    codes = risk_color(level)
    return clr(f" {level:<8} ", *codes)

def clr_status(status):
    palette = {
        "OPEN":        (C.BRED,),
        "IN_PROGRESS": (C.BYELLOW,),
        "CLOSED":      (C.BGREEN,),
    }
    codes = palette.get(status, (C.WHITE,))
    return clr(f"{status}", *codes)

# ─── Хранилище ────────────────────────────────────────────────

DB_FILE = "risks_dashboard.json"

def load_db():
    if os.path.exists(DB_FILE):
        with open(DB_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    # Начальные тестовые данные чтобы дашборд не был пустым
    return {
        "risks": [],
        "next_id": 1
    }

def save_db(db):
    with open(DB_FILE, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)
    print(clr(f"\n  ✔ Данные сохранены → {DB_FILE}", C.BGREEN))

# ─── UI helpers ───────────────────────────────────────────────

def sep(char="─", w=70, c=C.DIM):
    print(clr(char * w, c))

def section(title):
    print()
    sep("═", 70, C.BCYAN)
    print(clr(f"  {title}", C.BCYAN, C.BOLD))
    sep("═", 70, C.BCYAN)

def ask(text, default=None):
    hint = f" [{default}]" if default else ""
    val = input(clr(f"  → {text}{hint}: ", C.BWHITE)).strip()
    return val if val else default

def ask_int(text, lo, hi, default=None):
    while True:
        raw = ask(text, str(default) if default else None)
        try:
            v = int(raw)
            if lo <= v <= hi:
                return v
        except (TypeError, ValueError):
            pass
        print(clr(f"    ⚠  Введите число от {lo} до {hi}", C.BYELLOW))

def ask_choice(text, choices):
    display = " / ".join(choices)
    while True:
        val = ask(f"{text} ({display})").upper()
        if val in choices:
            return val
        print(clr(f"    ⚠  Допустимые значения: {display}", C.BYELLOW))

def banner():
    print()
    print(clr("╔══════════════════════════════════════════════════════════════════╗", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("  ██████╗  █████╗ ███████╗██╗  ██╗██████╗  ██████╗  █████╗ ██████╗ ", C.BBLUE) + clr("║", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("  ██╔══██╗██╔══██╗██╔════╝██║  ██║██╔══██╗██╔═══██╗██╔══██╗██╔══██╗", C.BBLUE) + clr("║", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("  ██║  ██║███████║███████╗███████║██████╔╝██║   ██║███████║██████╔╝", C.BBLUE) + clr("║", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("  ██║  ██║██╔══██║╚════██║██╔══██║██╔══██╗██║   ██║██╔══██║██╔══██╗", C.BBLUE) + clr("║", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("  ██████╔╝██║  ██║███████║██║  ██║██████╔╝╚██████╔╝██║  ██║██║  ██║", C.BBLUE) + clr("║", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("  ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝", C.BBLUE) + clr("║", C.BCYAN))
    print(clr("║", C.BCYAN) + clr("              МОНИТОРИНГ И ДАШБОРД РИСКОВ                             ", C.BWHITE, C.BOLD) + clr("║", C.BCYAN))
    print(clr("╚══════════════════════════════════════════════════════════════════╝", C.BCYAN))
    print()

# ─── Прогресс-бар ─────────────────────────────────────────────

def bar(count, max_count, width=20):
    if max_count == 0:
        return clr("░" * width, C.DIM)
    filled = round(count / max_count * width)
    return clr("█" * filled, C.BWHITE) + clr("░" * (width - filled), C.DIM)

# ─── Дашборд ──────────────────────────────────────────────────

def show_dashboard(db):
    risks = db["risks"]
    today = datetime.now().strftime("%d.%m.%Y  %H:%M")

    section(f"ДАШБОРД РИСКОВ  —  {today}")

    total = len(risks)
    if total == 0:
        print(clr("\n  Реестр рисков пуст. Добавьте первый риск (пункт 1).\n", C.BYELLOW))
        return

    # Подсчёт по уровням
    levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    counts = {l: sum(1 for r in risks if r["level"] == l) for l in levels}
    max_c  = max(counts.values()) if counts else 1

    # Подсчёт по статусам
    statuses = ["OPEN", "IN_PROGRESS", "CLOSED"]
    s_counts = {s: sum(1 for r in risks if r["status"] == s) for s in statuses}

    print()
    print(clr(f"  Всего рисков: ", C.BCYAN) + clr(total, C.BWHITE, C.BOLD))
    print()

    # Визуальный дашборд по уровням
    print(clr("  ┌─────────────────────────────────────────────────┐", C.BCYAN))
    print(clr("  │", C.BCYAN) + clr("   УРОВНИ РИСКОВ", C.BWHITE, C.BOLD) + clr("                                    │", C.BCYAN))
    print(clr("  ├─────────────────────────────────────────────────┤", C.BCYAN))

    level_icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
    for lvl in levels:
        cnt = counts[lvl]
        pct = int(cnt / total * 100) if total else 0
        b   = bar(cnt, max_c, 18)
        icon = level_icons[lvl]
        codes = risk_color(lvl)
        lvl_str = clr(f"{lvl:<8}", *codes)
        print(
            clr("  │ ", C.BCYAN) +
            f"{icon} {lvl_str}" +
            f"  {b}  " +
            clr(f"{cnt:>2}", C.BWHITE, C.BOLD) +
            clr(f"  ({pct:>3}%)", C.DIM) +
            clr("  │", C.BCYAN)
        )

    print(clr("  ├─────────────────────────────────────────────────┤", C.BCYAN))
    print(clr("  │", C.BCYAN) + clr("   СТАТУСЫ", C.BWHITE, C.BOLD) + clr("                                          │", C.BCYAN))
    print(clr("  ├─────────────────────────────────────────────────┤", C.BCYAN))

    status_icons = {"OPEN": "🔓", "IN_PROGRESS": "⚙️ ", "CLOSED": "✅"}
    status_labels = {"OPEN": "Открыт      ", "IN_PROGRESS": "В работе    ", "CLOSED": "Закрыт      "}
    for st in statuses:
        cnt = s_counts[st]
        b   = bar(cnt, total, 18)
        pct = int(cnt / total * 100) if total else 0
        icon = status_icons[st]
        label = clr_status(st)
        print(
            clr("  │ ", C.BCYAN) +
            f"{icon} {label:<20}" +
            f"  {b}  " +
            clr(f"{cnt:>2}", C.BWHITE, C.BOLD) +
            clr(f"  ({pct:>3}%)", C.DIM) +
            clr("  │", C.BCYAN)
        )

    print(clr("  └─────────────────────────────────────────────────┘", C.BCYAN))

# ─── Таблица рисков ───────────────────────────────────────────

PRIORITY = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}

def show_table(db):
    risks = db["risks"]
    if not risks:
        print(clr("\n  Реестр пуст.\n", C.BYELLOW))
        return

    section("РЕЕСТР РИСКОВ — СОРТИРОВКА ПО ПРИОРИТЕТУ")

    sorted_risks = sorted(risks, key=lambda r: PRIORITY.get(r["level"], 9))

    print()
    # Заголовок
    print(
        clr(f"{'ID':>3}", C.BCYAN, C.BOLD) + "  " +
        clr(f"{'Уровень':<12}", C.BCYAN, C.BOLD) +
        clr(f"{'Описание':<35}", C.BCYAN, C.BOLD) +
        clr(f"{'Владелец':<18}", C.BCYAN, C.BOLD) +
        clr(f"{'Статус':<13}", C.BCYAN, C.BOLD) +
        clr(f"{'Обнаружен':<13}", C.BCYAN, C.BOLD) +
        clr(f"{'Обновлён'}", C.BCYAN, C.BOLD)
    )
    sep("─", 110)

    for r in sorted_risks:
        desc = r["description"]
        if len(desc) > 33:
            desc = desc[:31] + ".."
        owner = r.get("owner", "—")
        if len(owner) > 16:
            owner = owner[:14] + ".."

        codes = risk_color(r["level"])
        row_c = codes[0] if codes else C.WHITE

        print(
            clr(f"{r['id']:>3}", row_c) + "  " +
            clr_risk(r["level"]) + "  " +
            clr(f"{desc:<35}", row_c) +
            clr(f"{owner:<18}", C.BWHITE) +
            clr_status(r["status"]) + "  " * (max(0, 11 - len(r["status"]))) +
            clr(f"  {r['created_at']:<13}", C.DIM) +
            clr(r["updated_at"], C.DIM)
        )

    sep("─", 110)
    counts = {l: sum(1 for r in risks if r["level"] == l) for l in ["CRITICAL","HIGH","MEDIUM","LOW"]}
    print(
        clr(f"  Итого: {len(risks)}", C.BCYAN) + "  |  " +
        clr(f"CRITICAL: {counts['CRITICAL']}", C.BRED, C.BOLD) + "  " +
        clr(f"HIGH: {counts['HIGH']}", C.BORANGE) + "  " +
        clr(f"MEDIUM: {counts['MEDIUM']}", C.BYELLOW) + "  " +
        clr(f"LOW: {counts['LOW']}", C.BGREEN)
    )

# ─── Добавить риск ────────────────────────────────────────────

def add_risk(db):
    section("ДОБАВЛЕНИЕ НОВОГО РИСКА")
    print()

    description = ask("Описание риска")
    if not description:
        print(clr("  ⚠  Описание не может быть пустым", C.BYELLOW))
        return

    owner = ask("Владелец риска (ФИО / отдел)", "Не назначен")

    print(clr("\n  Уровень риска:", C.BCYAN))
    for lvl in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        print(f"    {clr_risk(lvl)}")
    level = ask_choice("Уровень", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])

    now = datetime.now().strftime("%d.%m.%Y")

    risk = {
        "id":          db["next_id"],
        "description": description,
        "owner":       owner,
        "level":       level,
        "status":      "OPEN",
        "created_at":  now,
        "updated_at":  now,
    }

    db["risks"].append(risk)
    db["next_id"] += 1
    save_db(db)

    print()
    print(clr("  ✔ Риск успешно добавлен:", C.BGREEN, C.BOLD))
    print(f"  ID:       {clr(risk['id'], C.BWHITE, C.BOLD)}")
    print(f"  Уровень:  {clr_risk(level)}")
    print(f"  Владелец: {clr(owner, C.BWHITE)}")
    print(f"  Статус:   {clr_status('OPEN')}")

# ─── Изменить статус ──────────────────────────────────────────

STATUSES = ["OPEN", "IN_PROGRESS", "CLOSED"]
STATUS_LABELS = {
    "OPEN":        "Открыт    — угроза активна, меры не приняты",
    "IN_PROGRESS": "В работе  — ведётся устранение",
    "CLOSED":      "Закрыт    — риск устранён или принят",
}

def change_status(db):
    risks = db["risks"]
    if not risks:
        print(clr("\n  Нет рисков для обновления.\n", C.BYELLOW))
        return

    show_table(db)
    print()

    try:
        rid = int(ask("ID риска для изменения статуса (0 — назад)", "0"))
    except (ValueError, TypeError):
        return
    if rid == 0:
        return

    found = next((r for r in risks if r["id"] == rid), None)
    if not found:
        print(clr(f"\n  Риск #{rid} не найден.\n", C.BYELLOW))
        return

    print(clr(f"\n  Текущий статус: ", C.BCYAN) + clr_status(found["status"]))
    print(clr("\n  Выберите новый статус:", C.BCYAN))
    for i, s in enumerate(STATUSES, 1):
        print(f"  {clr(i, C.BWHITE, C.BOLD)}  {clr_status(s)}  — {STATUS_LABELS[s]}")

    try:
        choice = int(ask("Номер статуса (1-3)", "1"))
        new_status = STATUSES[choice - 1]
    except (ValueError, IndexError):
        print(clr("  ⚠  Некорректный выбор", C.BYELLOW))
        return

    found["status"]     = new_status
    found["updated_at"] = datetime.now().strftime("%d.%m.%Y")
    save_db(db)

    print(clr(f"\n  ✔ Статус риска #{rid} обновлён: ", C.BGREEN) + clr_status(new_status))

# ─── Детальный просмотр ───────────────────────────────────────

def view_detail(db):
    risks = db["risks"]
    if not risks:
        print(clr("\n  Нет рисков.\n", C.BYELLOW))
        return

    show_table(db)
    print()

    try:
        rid = int(ask("ID риска для просмотра (0 — назад)", "0"))
    except (ValueError, TypeError):
        return
    if rid == 0:
        return

    r = next((x for x in risks if x["id"] == rid), None)
    if not r:
        print(clr(f"\n  Риск #{rid} не найден.\n", C.BYELLOW))
        return

    section(f"РИСК #{r['id']} — ДЕТАЛИ")
    print()
    print(f"  {clr('Описание:  ', C.BCYAN, C.BOLD)}{clr(r['description'], C.BWHITE)}")
    print(f"  {clr('Владелец:  ', C.CYAN)}{r['owner']}")
    print(f"  {clr('Уровень:   ', C.CYAN)}{clr_risk(r['level'])}")
    print(f"  {clr('Статус:    ', C.CYAN)}{clr_status(r['status'])}")
    print(f"  {clr('Обнаружен: ', C.CYAN)}{r['created_at']}")
    print(f"  {clr('Обновлён:  ', C.CYAN)}{r['updated_at']}")

    # Рекомендации по уровню
    recs = {
        "CRITICAL": ["🚨 Немедленное реагирование — устранить в течение 24 часов",
                     "🔒 Изолировать затронутые системы",
                     "📣 Уведомить руководство и команду безопасности"],
        "HIGH":     ["⚠️  Устранить в течение 7 дней",
                     "🔍 Провести детальный анализ уязвимости",
                     "📊 Разработать план устранения с дедлайнами"],
        "MEDIUM":   ["📅 Запланировать устранение в течение 30 дней",
                     "📝 Задокументировать риск и принятые меры"],
        "LOW":      ["📌 Зафиксировать в реестре рисков",
                     "🕐 Устранить при плановом обслуживании"],
    }
    print(clr("\n  💡 Рекомендации:", C.BYELLOW, C.BOLD))
    for rec in recs.get(r["level"], []):
        print(f"    {rec}")
    sep()

# ─── Главное меню ─────────────────────────────────────────────

def main():
    if sys.platform == "win32":
        os.system("color")

    banner()
    db = load_db()
    print(clr(f"  Загружено рисков: {len(db['risks'])}", C.DIM))

    while True:
        print()
        sep("─", 52, C.CYAN)
        print(clr("  ГЛАВНОЕ МЕНЮ", C.BCYAN, C.BOLD))
        sep("─", 52, C.CYAN)
        print(clr("  1", C.BWHITE, C.BOLD) + clr(" — Добавить новый риск", C.WHITE))
        print(clr("  2", C.BWHITE, C.BOLD) + clr(" — Изменить статус риска", C.WHITE))
        print(clr("  3", C.BWHITE, C.BOLD) + clr(" — Показать дашборд", C.WHITE))
        print(clr("  4", C.BWHITE, C.BOLD) + clr(" — Список рисков (таблица)", C.WHITE))
        print(clr("  5", C.BWHITE, C.BOLD) + clr(" — Детальный просмотр риска", C.WHITE))
        print(clr("  6", C.BWHITE, C.BOLD) + clr(" — Показать путь к JSON-файлу", C.WHITE))
        print(clr("  0", C.BWHITE, C.BOLD) + clr(" — Выход", C.DIM))
        sep("─", 52, C.CYAN)

        choice = ask("Выбор", "").strip()

        if choice == "1":
            add_risk(db)
        elif choice == "2":
            change_status(db)
        elif choice == "3":
            show_dashboard(db)
        elif choice == "4":
            show_table(db)
        elif choice == "5":
            view_detail(db)
        elif choice == "6":
            path = os.path.abspath(DB_FILE)
            print(clr(f"\n  📁 JSON-файл: {path}", C.BCYAN))
            if os.path.exists(DB_FILE):
                size = os.path.getsize(DB_FILE)
                print(clr(f"  Размер: {size} байт  |  Рисков: {len(db['risks'])}", C.DIM))
        elif choice == "0":
            print(clr("\n  До свидания! Оставайтесь в безопасности 🛡️\n", C.BGREEN))
            sys.exit(0)
        else:
            print(clr("  ⚠  Неверный выбор. Введите число от 0 до 6.", C.BYELLOW))

if __name__ == "__main__":
    main()
#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║          СИСТЕМА ОЦЕНКИ И ПРИОРИТИЗАЦИИ РИСКОВ               ║
║          Risk Assessment Tool v1.0                           ║
║          Методики: CVSS v3.1 + Качественная матрица          ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import os
import sys
import math
from datetime import datetime

# ─── ANSI Цвета ───────────────────────────────────────────────────────────────

class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    ITALIC  = "\033[3m"

    BLACK   = "\033[30m"
    RED     = "\033[31m"
    GREEN   = "\033[32m"
    YELLOW  = "\033[33m"
    BLUE    = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN    = "\033[36m"
    WHITE   = "\033[37m"

    BRED    = "\033[91m"
    BGREEN  = "\033[92m"
    BYELLOW = "\033[93m"
    BBLUE   = "\033[94m"
    BMAGENTA= "\033[95m"
    BCYAN   = "\033[96m"
    BWHITE  = "\033[97m"

    BG_RED      = "\033[41m"
    BG_GREEN    = "\033[42m"
    BG_YELLOW   = "\033[43m"
    BG_BLUE     = "\033[44m"
    BG_MAGENTA  = "\033[45m"
    BG_CYAN     = "\033[46m"
    BG_WHITE    = "\033[47m"
    BG_BRED     = "\033[101m"

def color(text, *codes):
    return "".join(codes) + str(text) + C.RESET

def clr_risk(level):
    """Раскрасить уровень риска"""
    palette = {
        "LOW":      (C.BGREEN,),
        "MEDIUM":   (C.BYELLOW,),
        "HIGH":     (C.BRED,),
        "CRITICAL": (C.BG_BRED, C.BWHITE, C.BOLD),
    }
    codes = palette.get(level.upper(), (C.WHITE,))
    return color(f" {level} ", *codes)

# ─── CVSS v3.1 Базовые метрики ─────────────────────────────────────────────────

# Значения метрик согласно спецификации CVSS v3.1
CVSS_METRICS = {
    "AV": {  # Attack Vector
        "N": 0.85,   # Network
        "A": 0.62,   # Adjacent
        "L": 0.55,   # Local
        "P": 0.20,   # Physical
        "labels": {
            "N": "Сетевой (Network)",
            "A": "Смежный (Adjacent)",
            "L": "Локальный (Local)",
            "P": "Физический (Physical)"
        }
    },
    "AC": {  # Attack Complexity
        "L": 0.77,   # Low
        "H": 0.44,   # High
        "labels": {"L": "Низкая (Low)", "H": "Высокая (High)"}
    },
    "PR": {  # Privileges Required
        "N": 0.85,   # None
        "L": 0.62,   # Low     (scope unchanged)
        "H": 0.27,   # High    (scope unchanged)
        "L_SC": 0.50, # Low    (scope changed)
        "H_SC": 0.50, # High   (scope changed)
        "labels": {"N": "Нет (None)", "L": "Низкий (Low)", "H": "Высокий (High)"}
    },
    "UI": {  # User Interaction
        "N": 0.85,   # None
        "R": 0.62,   # Required
        "labels": {"N": "Не требуется (None)", "R": "Требуется (Required)"}
    },
    "S": {   # Scope
        "U": "Unchanged",
        "C": "Changed",
        "labels": {"U": "Не изменяется (Unchanged)", "C": "Изменяется (Changed)"}
    },
    "C": {   # Confidentiality Impact
        "N": 0.00,
        "L": 0.22,
        "H": 0.56,
        "labels": {"N": "Нет (None)", "L": "Низкое (Low)", "H": "Высокое (High)"}
    },
    "I": {   # Integrity Impact
        "N": 0.00,
        "L": 0.22,
        "H": 0.56,
        "labels": {"N": "Нет (None)", "L": "Низкое (Low)", "H": "Высокое (High)"}
    },
    "A": {   # Availability Impact
        "N": 0.00,
        "L": 0.22,
        "H": 0.56,
        "labels": {"N": "Нет (None)", "L": "Низкое (Low)", "H": "Высокое (High)"}
    },
}

# ─── Файл хранения рисков ──────────────────────────────────────────────────────

RISKS_FILE = "risks_database.json"

def load_risks():
    if os.path.exists(RISKS_FILE):
        with open(RISKS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return []

def save_risks(risks):
    with open(RISKS_FILE, "w", encoding="utf-8") as f:
        json.dump(risks, f, ensure_ascii=False, indent=2)
    print(color(f"\n  ✔ Риски сохранены в файл: {RISKS_FILE}", C.BGREEN))

# ─── Расчёт CVSS v3.1 ──────────────────────────────────────────────────────────

def calc_cvss(av, ac, pr, ui, s, c_imp, i_imp, a_imp):
    """
    Расчёт базового балла CVSS v3.1 по официальной формуле.
    Возвращает (score, vector_string).
    """
    av_val = CVSS_METRICS["AV"][av]
    ac_val = CVSS_METRICS["AC"][ac]

    # PR зависит от Scope
    if s == "C":
        pr_key = pr + "_SC" if pr in ("L", "H") else pr
        pr_val = CVSS_METRICS["PR"].get(pr_key, CVSS_METRICS["PR"][pr])
    else:
        pr_val = CVSS_METRICS["PR"][pr]

    ui_val  = CVSS_METRICS["UI"][ui]
    c_val   = CVSS_METRICS["C"][c_imp]
    i_val   = CVSS_METRICS["I"][i_imp]
    a_val   = CVSS_METRICS["A"][a_imp]

    # ISCBase
    isc_base = 1 - (1 - c_val) * (1 - i_val) * (1 - a_val)

    # ISC с учётом Scope
    if s == "U":
        isc = 6.42 * isc_base
    else:
        isc = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)

    # Exploitability
    exploitability = 8.22 * av_val * ac_val * pr_val * ui_val

    # Base Score
    if isc <= 0:
        base_score = 0.0
    else:
        if s == "U":
            raw = min(isc + exploitability, 10)
        else:
            raw = min(1.08 * (isc + exploitability), 10)
        # Округление вверх до 1 дес. знака
        base_score = math.ceil(raw * 10) / 10

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c_imp}/I:{i_imp}/A:{a_imp}"
    return round(base_score, 1), vector

def cvss_severity(score):
    if score == 0.0:         return "NONE"
    elif score <= 3.9:       return "LOW"
    elif score <= 6.9:       return "MEDIUM"
    elif score <= 8.9:       return "HIGH"
    else:                    return "CRITICAL"

# ─── Качественная оценка риска ────────────────────────────────────────────────

def qualitative_risk(probability, impact, vulnerability, exposure, detectability):
    """
    Качественная матрица по 5 критериям.
    Возвращает числовую оценку и уровень.
    """
    # Взвешенная сумма
    score = (probability * 0.25 +
             impact      * 0.30 +
             vulnerability * 0.20 +
             exposure    * 0.15 +
             detectability * 0.10)

    if score <= 1.5:     level = "LOW"
    elif score <= 2.8:   level = "MEDIUM"
    elif score <= 4.0:   level = "HIGH"
    else:                level = "CRITICAL"

    return round(score, 2), level

# ─── Рекомендации ─────────────────────────────────────────────────────────────

RECOMMENDATIONS = {
    "CRITICAL": [
        "🚨 Немедленное реагирование — устранить в течение 24 часов",
        "🔒 Изолировать затронутые системы от сети",
        "📣 Уведомить руководство и команду безопасности",
        "📋 Провести экстренный аудит инцидента",
        "🛡️  Применить временные компенсирующие меры",
    ],
    "HIGH": [
        "⚠️  Устранить в течение 7 дней",
        "🔍 Провести детальный анализ уязвимости",
        "📊 Разработать план устранения с дедлайнами",
        "🧪 Протестировать патч в тестовой среде перед применением",
    ],
    "MEDIUM": [
        "📅 Запланировать устранение в течение 30 дней",
        "📝 Задокументировать риск и принятые меры",
        "🔄 Добавить в регулярный цикл управления уязвимостями",
    ],
    "LOW": [
        "📌 Зафиксировать в реестре рисков",
        "🕐 Устранить при плановом обслуживании системы",
        "📖 Обновить документацию по безопасности",
    ],
}

# ─── UI ────────────────────────────────────────────────────────────────────────

def banner():
    print()
    print(color("╔══════════════════════════════════════════════════════════════════╗", C.BCYAN))
    print(color("║", C.BCYAN) + color("   ██████╗ ██╗███████╗██╗  ██╗    ████████╗ ██████╗  ██████╗ ██╗     ", C.BBLUE) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("   ██╔══██╗██║██╔════╝██║ ██╔╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ", C.BBLUE) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("   ██████╔╝██║███████╗█████╔╝        ██║   ██║   ██║██║   ██║██║     ", C.BBLUE) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("   ██╔══██╗██║╚════██║██╔═██╗        ██║   ██║   ██║██║   ██║██║     ", C.BBLUE) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("   ██║  ██║██║███████║██║  ██╗       ██║   ╚██████╔╝╚██████╔╝███████╗", C.BBLUE) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("   ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝      ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝", C.BBLUE) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("              СИСТЕМА ОЦЕНКИ И ПРИОРИТИЗАЦИИ РИСКОВ                   ", C.BWHITE, C.BOLD) + color("║", C.BCYAN))
    print(color("║", C.BCYAN) + color("              Методики: CVSS v3.1  +  Качественная матрица            ", C.BCYAN, C.ITALIC) + color("║", C.BCYAN))
    print(color("╚══════════════════════════════════════════════════════════════════╝", C.BCYAN))
    print()

def separator(char="─", width=68, color_code=C.DIM):
    print(color(char * width, color_code))

def section(title):
    print()
    separator("═", 68, C.BCYAN)
    print(color(f"  {title}", C.BCYAN, C.BOLD))
    separator("═", 68, C.BCYAN)

def prompt(text, default=None):
    hint = f" [{default}]" if default else ""
    val = input(color(f"  → {text}{hint}: ", C.BWHITE)).strip()
    return val if val else default

def prompt_int(text, min_val, max_val, default=None):
    while True:
        val = prompt(text, default)
        try:
            v = int(val)
            if min_val <= v <= max_val:
                return v
        except (TypeError, ValueError):
            pass
        print(color(f"    ⚠ Введите число от {min_val} до {max_val}", C.BYELLOW))

def prompt_choice(text, choices, labels=None):
    """Выбор из списка допустимых значений"""
    display = "/".join(choices)
    if labels:
        for k, v in labels.items():
            print(color(f"    {k}", C.BCYAN, C.BOLD) + color(f" — {v}", C.WHITE))
    while True:
        val = prompt(f"{text} ({display})").upper()
        if val in choices:
            return val
        print(color(f"    ⚠ Допустимые значения: {display}", C.BYELLOW))

# ─── Ввод нового риска ────────────────────────────────────────────────────────

def input_qualitative_criteria():
    """Ввод 5 качественных критериев оценки риска (1-5)"""
    section("КАЧЕСТВЕННЫЕ КРИТЕРИИ (10 параметров)")

    print(color("\n  [1/5] ВЕРОЯТНОСТЬ РЕАЛИЗАЦИИ", C.BMAGENTA, C.BOLD))
    print(color("  Насколько вероятно, что угроза будет реализована?\n"
                "  1=Очень низкая  2=Низкая  3=Средняя  4=Высокая  5=Критическая", C.DIM))
    probability = prompt_int("Вероятность (1-5)", 1, 5)

    print(color("\n  [2/5] ВОЗДЕЙСТВИЕ НА БИЗНЕС", C.BMAGENTA, C.BOLD))
    print(color("  Каков ущерб для организации при реализации угрозы?\n"
                "  1=Незначительный  2=Малый  3=Умеренный  4=Значительный  5=Катастрофический", C.DIM))
    impact = prompt_int("Воздействие (1-5)", 1, 5)

    print(color("\n  [3/5] УЯЗВИМОСТЬ СИСТЕМЫ", C.BMAGENTA, C.BOLD))
    print(color("  Насколько уязвима система к данной угрозе?\n"
                "  1=Защищена  2=Слабо уязвима  3=Уязвима  4=Сильно уязвима  5=Критически уязвима", C.DIM))
    vulnerability = prompt_int("Уязвимость (1-5)", 1, 5)

    print(color("\n  [4/5] УРОВЕНЬ ЭКСПОЗИЦИИ", C.BMAGENTA, C.BOLD))
    print(color("  Как широко система подвержена угрозе?\n"
                "  1=Внутренняя сеть  2=Ограниченный доступ  3=Партнёры  4=Интернет  5=Публичная", C.DIM))
    exposure = prompt_int("Экспозиция (1-5)", 1, 5)

    print(color("\n  [5/5] ОБНАРУЖИВАЕМОСТЬ УГРОЗЫ", C.BMAGENTA, C.BOLD))
    print(color("  Насколько сложно обнаружить атаку?\n"
                "  1=Легко  2=Несложно  3=Умеренно  4=Сложно  5=Практически невозможно", C.DIM))
    detectability = prompt_int("Сложность обнаружения (1-5)", 1, 5)

    return probability, impact, vulnerability, exposure, detectability

def input_cvss_criteria():
    """Ввод 8 критериев CVSS v3.1"""
    section("CVSS v3.1 БАЗОВЫЕ МЕТРИКИ (8 параметров)")

    print(color("\n  [1/8] ВЕКТОР АТАКИ (Attack Vector)", C.BBLUE, C.BOLD))
    av = prompt_choice("AV", ["N", "A", "L", "P"], CVSS_METRICS["AV"]["labels"])

    print(color("\n  [2/8] СЛОЖНОСТЬ АТАКИ (Attack Complexity)", C.BBLUE, C.BOLD))
    ac = prompt_choice("AC", ["L", "H"], CVSS_METRICS["AC"]["labels"])

    print(color("\n  [3/8] ТРЕБУЕМЫЕ ПРИВИЛЕГИИ (Privileges Required)", C.BBLUE, C.BOLD))
    pr = prompt_choice("PR", ["N", "L", "H"], CVSS_METRICS["PR"]["labels"])

    print(color("\n  [4/8] ВЗАИМОДЕЙСТВИЕ С ПОЛЬЗОВАТЕЛЕМ (User Interaction)", C.BBLUE, C.BOLD))
    ui = prompt_choice("UI", ["N", "R"], CVSS_METRICS["UI"]["labels"])

    print(color("\n  [5/8] ОБЛАСТЬ ВОЗДЕЙСТВИЯ (Scope)", C.BBLUE, C.BOLD))
    s = prompt_choice("S", ["U", "C"], CVSS_METRICS["S"]["labels"])

    print(color("\n  [6/8] КОНФИДЕНЦИАЛЬНОСТЬ (Confidentiality Impact)", C.BBLUE, C.BOLD))
    c_imp = prompt_choice("C", ["N", "L", "H"], CVSS_METRICS["C"]["labels"])

    print(color("\n  [7/8] ЦЕЛОСТНОСТЬ (Integrity Impact)", C.BBLUE, C.BOLD))
    i_imp = prompt_choice("I", ["N", "L", "H"], CVSS_METRICS["I"]["labels"])

    print(color("\n  [8/8] ДОСТУПНОСТЬ (Availability Impact)", C.BBLUE, C.BOLD))
    a_imp = prompt_choice("A", ["N", "L", "H"], CVSS_METRICS["A"]["labels"])

    return av, ac, pr, ui, s, c_imp, i_imp, a_imp

def add_risk(risks):
    """Интерактивный ввод нового риска"""
    section("ДОБАВЛЕНИЕ НОВОГО РИСКА")

    print()
    description = prompt("Описание риска")
    if not description:
        print(color("  ⚠ Описание не может быть пустым", C.BYELLOW))
        return

    category = prompt("Категория (напр. Network / Application / Physical / Human)", "General")
    asset = prompt("Затронутый актив (система/сервис/данные)", "Не указан")

    # Качественные критерии
    prob, imp, vuln, expo, detect = input_qualitative_criteria()

    # CVSS критерии
    print()
    use_cvss = prompt("Использовать расчёт CVSS v3.1? (y/n)", "y").lower()

    cvss_score = None
    cvss_vector = None
    cvss_sev = None

    if use_cvss == "y":
        av, ac, pr, ui, s, c_imp, i_imp, a_imp = input_cvss_criteria()
        cvss_score, cvss_vector = calc_cvss(av, ac, pr, ui, s, c_imp, i_imp, a_imp)
        cvss_sev = cvss_severity(cvss_score)

    # Рассчитать качественный риск
    qual_score, qual_level = qualitative_risk(prob, imp, vuln, expo, detect)

    # Итоговый уровень: берём максимальный из двух оценок
    levels_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    if cvss_sev:
        final_level = levels_order[max(levels_order.index(qual_level),
                                       levels_order.index(cvss_sev))]
    else:
        final_level = qual_level

    # Приоритет (1=наивысший)
    priority = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}[final_level]

    risk = {
        "id": len(risks) + 1,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "description": description,
        "category": category,
        "asset": asset,
        "criteria": {
            "probability":    prob,
            "impact":         imp,
            "vulnerability":  vuln,
            "exposure":       expo,
            "detectability":  detect,
        },
        "qualitative": {
            "score": qual_score,
            "level": qual_level,
        },
        "cvss": {
            "score":  cvss_score,
            "vector": cvss_vector,
            "severity": cvss_sev,
        },
        "final_level": final_level,
        "priority": priority,
        "status": "OPEN",
    }

    risks.append(risk)
    save_risks(risks)
    print_risk_detail(risk)

# ─── Вывод одного риска ───────────────────────────────────────────────────────

def print_risk_detail(r):
    section(f"РЕЗУЛЬТАТ ОЦЕНКИ — Риск #{r['id']}")

    print()
    print(color("  ОПИСАНИЕ:  ", C.BCYAN, C.BOLD) + color(r["description"], C.BWHITE))
    print(color("  Категория: ", C.CYAN) + r["category"] + "   " +
          color("Актив: ", C.CYAN) + r["asset"])
    print(color("  Дата:      ", C.CYAN) + r["created_at"])

    separator()

    # Качественные критерии
    crit = r["criteria"]
    print(color("\n  📊 КАЧЕСТВЕННЫЕ КРИТЕРИИ:", C.BMAGENTA, C.BOLD))
    rows = [
        ("Вероятность",         crit["probability"]),
        ("Воздействие",         crit["impact"]),
        ("Уязвимость",          crit["vulnerability"]),
        ("Экспозиция",          crit["exposure"]),
        ("Сложность обнаружения",crit["detectability"]),
    ]
    for name, val in rows:
        bar = _bar(val, 5)
        print(f"  {name:<28} {bar}  {color(val, C.BWHITE, C.BOLD)}/5")

    ql = r["qualitative"]
    print(f"\n  {'Качественный балл:':<28} {color(ql['score'], C.BWHITE, C.BOLD)}/5.00")
    print(f"  {'Качественный уровень:':<28} {clr_risk(ql['level'])}")

    # CVSS
    cvss = r.get("cvss", {})
    if cvss.get("score") is not None:
        print(color("\n  🛡️  CVSS v3.1:", C.BBLUE, C.BOLD))
        print(f"  {'Базовый балл:':<28} {color(cvss['score'], C.BWHITE, C.BOLD)}/10.0")
        print(f"  {'Уровень CVSS:':<28} {clr_risk(cvss['severity'])}")
        print(color(f"\n  Вектор: {cvss['vector']}", C.DIM))

    separator()

    # Итог
    fl = r["final_level"]
    pri = r["priority"]
    print(color(f"\n  ✦ ИТОГОВЫЙ УРОВЕНЬ РИСКА: ", C.BWHITE, C.BOLD) + clr_risk(fl))
    print(color(f"  ✦ ПРИОРИТЕТ: ", C.BWHITE, C.BOLD) +
          color(f"#{pri}", C.BWHITE, C.BOLD) +
          color(" (1 = наивысший)", C.DIM))

    # Рекомендации
    print(color("\n  💡 РЕКОМЕНДАЦИИ:", C.BYELLOW, C.BOLD))
    for rec in RECOMMENDATIONS[fl]:
        print(f"    {rec}")

    separator()

def _bar(val, max_val):
    """ASCII прогресс-бар"""
    filled = round(val / max_val * 10)
    palette = {1: C.BGREEN, 2: C.BGREEN, 3: C.BYELLOW, 4: C.BRED, 5: C.BRED}
    c_code = palette.get(val, C.WHITE)
    return color("█" * filled, c_code) + color("░" * (10 - filled), C.DIM)

# ─── Таблица рисков ───────────────────────────────────────────────────────────

def print_table(risks):
    if not risks:
        print(color("\n  Реестр рисков пуст. Добавьте первый риск.\n", C.BYELLOW))
        return

    section("РЕЕСТР РИСКОВ — ТАБЛИЦА ПРИОРИТЕТОВ")

    # Сортировка по приоритету, затем по CVSS
    def sort_key(r):
        cvss = r.get("cvss", {}).get("score") or 0
        return (r["priority"], -cvss)

    sorted_risks = sorted(risks, key=sort_key)

    # Заголовок
    print()
    hdr = (
        color(f"{'№':>3}", C.BCYAN, C.BOLD) + "  " +
        color(f"{'Описание':<32}", C.BCYAN, C.BOLD) +
        color(f"{'Уровень':<12}", C.BCYAN, C.BOLD) +
        color(f"{'Приор.':<8}", C.BCYAN, C.BOLD) +
        color(f"{'Кач.балл':<10}", C.BCYAN, C.BOLD) +
        color(f"{'CVSS':<7}", C.BCYAN, C.BOLD) +
        color(f"{'Статус':<10}", C.BCYAN, C.BOLD) +
        color(f"{'Дата'}", C.BCYAN, C.BOLD)
    )
    print(hdr)
    separator("─", 95)

    for r in sorted_risks:
        desc = r["description"][:30] + ".." if len(r["description"]) > 32 else r["description"]
        fl = r["final_level"]
        pri = r["priority"]
        qs = r["qualitative"]["score"]
        cvss_s = r.get("cvss", {}).get("score")
        cvss_str = f"{cvss_s:.1f}" if cvss_s is not None else "  —  "
        status = r.get("status", "OPEN")
        status_col = C.BRED if status == "OPEN" else C.BGREEN

        # Цвет строки по уровню
        row_c = {
            "CRITICAL": C.BRED,
            "HIGH":     C.BYELLOW,
            "MEDIUM":   C.BWHITE,
            "LOW":      C.BGREEN,
        }.get(fl, C.WHITE)

        print(
            color(f"{r['id']:>3}", row_c) + "  " +
            color(f"{desc:<32}", row_c) +
            clr_risk(fl) + "  " +
            color(f"{'#' + str(pri):<8}", C.BWHITE, C.BOLD) +
            color(f"{qs:<10}", row_c) +
            color(f"{cvss_str:<7}", row_c) +
            color(f"{status:<10}", status_col) +
            color(r["created_at"], C.DIM)
        )

    separator("─", 95)
    print(color(f"  Всего рисков: {len(risks)}", C.BCYAN) + "  |  " +
          color(f"CRITICAL: {sum(1 for r in risks if r['final_level']=='CRITICAL')}", C.BRED, C.BOLD) + "  " +
          color(f"HIGH: {sum(1 for r in risks if r['final_level']=='HIGH')}", C.BYELLOW) + "  " +
          color(f"MEDIUM: {sum(1 for r in risks if r['final_level']=='MEDIUM')}", C.BWHITE) + "  " +
          color(f"LOW: {sum(1 for r in risks if r['final_level']=='LOW')}", C.BGREEN))

# ─── Детальный просмотр риска ─────────────────────────────────────────────────

def view_risk(risks):
    if not risks:
        print(color("\n  Нет сохранённых рисков.\n", C.BYELLOW))
        return
    print_table(risks)
    print()
    try:
        rid = int(prompt("Введите ID риска для просмотра (0 — назад)", "0"))
    except (ValueError, TypeError):
        return
    if rid == 0:
        return
    found = next((r for r in risks if r["id"] == rid), None)
    if found:
        print_risk_detail(found)
    else:
        print(color(f"\n  Риск #{rid} не найден.\n", C.BYELLOW))

# ─── Изменить статус риска ────────────────────────────────────────────────────

def update_status(risks):
    if not risks:
        print(color("\n  Нет сохранённых рисков.\n", C.BYELLOW))
        return
    print_table(risks)
    print()
    try:
        rid = int(prompt("Введите ID риска для обновления статуса (0 — назад)", "0"))
    except (ValueError, TypeError):
        return
    if rid == 0:
        return
    found = next((r for r in risks if r["id"] == rid), None)
    if not found:
        print(color(f"\n  Риск #{rid} не найден.\n", C.BYELLOW))
        return

    print(color("\n  Статусы:", C.BCYAN))
    statuses = ["OPEN", "IN_PROGRESS", "MITIGATED", "ACCEPTED", "CLOSED"]
    for i, s in enumerate(statuses, 1):
        print(f"  {i}. {s}")
    try:
        choice = int(prompt("Выберите статус (1-5)", "1"))
        found["status"] = statuses[choice - 1]
        save_risks(risks)
        print(color(f"\n  ✔ Статус риска #{rid} обновлён: {found['status']}", C.BGREEN))
    except (ValueError, IndexError):
        print(color("  ⚠ Некорректный выбор", C.BYELLOW))

# ─── Статистика ───────────────────────────────────────────────────────────────

def print_stats(risks):
    if not risks:
        print(color("\n  Нет данных для статистики.\n", C.BYELLOW))
        return
    section("СТАТИСТИКА И АНАЛИТИКА")
    total = len(risks)
    by_level = {l: sum(1 for r in risks if r["final_level"] == l) for l in ["CRITICAL","HIGH","MEDIUM","LOW"]}
    by_status = {}
    for r in risks:
        s = r.get("status", "OPEN")
        by_status[s] = by_status.get(s, 0) + 1

    cvss_scores = [r["cvss"]["score"] for r in risks if r.get("cvss", {}).get("score")]
    avg_cvss = sum(cvss_scores) / len(cvss_scores) if cvss_scores else None

    print(f"\n  Всего рисков:   {color(total, C.BWHITE, C.BOLD)}")
    print(color("\n  По уровням:", C.BCYAN, C.BOLD))
    for lvl, cnt in by_level.items():
        pct = cnt / total * 100
        bar = _bar(cnt, max(by_level.values()) or 1)
        print(f"  {clr_risk(lvl)}  {bar}  {color(cnt, C.BWHITE, C.BOLD)} ({pct:.0f}%)")

    print(color("\n  По статусам:", C.BCYAN, C.BOLD))
    for st, cnt in sorted(by_status.items()):
        print(f"  {'  ' + st:<18} {color(cnt, C.BWHITE, C.BOLD)}")

    if avg_cvss is not None:
        print(f"\n  Средний CVSS:  {color(f'{avg_cvss:.1f}', C.BWHITE, C.BOLD)}")
        print(f"  Макс. CVSS:    {color(f'{max(cvss_scores):.1f}', C.BRED, C.BOLD)}")

# ─── Главное меню ─────────────────────────────────────────────────────────────

def main_menu():
    banner()
    risks = load_risks()
    print(color(f"  Загружено рисков из базы: {len(risks)}", C.DIM))

    while True:
        print()
        separator("─", 50, C.CYAN)
        print(color("  ГЛАВНОЕ МЕНЮ", C.BCYAN, C.BOLD))
        separator("─", 50, C.CYAN)
        print(color("  1", C.BWHITE, C.BOLD) + color(" — Добавить новый риск", C.WHITE))
        print(color("  2", C.BWHITE, C.BOLD) + color(" — Просмотреть таблицу рисков", C.WHITE))
        print(color("  3", C.BWHITE, C.BOLD) + color(" — Детальный просмотр риска", C.WHITE))
        print(color("  4", C.BWHITE, C.BOLD) + color(" — Обновить статус риска", C.WHITE))
        print(color("  5", C.BWHITE, C.BOLD) + color(" — Статистика", C.WHITE))
        print(color("  6", C.BWHITE, C.BOLD) + color(" — Экспорт / показать путь к JSON", C.WHITE))
        print(color("  0", C.BWHITE, C.BOLD) + color(" — Выход", C.DIM))
        separator("─", 50, C.CYAN)

        choice = prompt("Выбор").strip()

        if choice == "1":
            add_risk(risks)
        elif choice == "2":
            print_table(risks)
        elif choice == "3":
            view_risk(risks)
        elif choice == "4":
            update_status(risks)
        elif choice == "5":
            print_stats(risks)
        elif choice == "6":
            path = os.path.abspath(RISKS_FILE)
            print(color(f"\n  📁 JSON-файл: {path}", C.BCYAN))
            if os.path.exists(RISKS_FILE):
                size = os.path.getsize(RISKS_FILE)
                print(color(f"  Размер файла: {size} байт  |  Рисков: {len(risks)}", C.DIM))
        elif choice == "0":
            print(color("\n  До свидания! Оставайтесь в безопасности 🛡️\n", C.BGREEN))
            sys.exit(0)
        else:
            print(color("  ⚠ Неверный выбор. Введите число от 0 до 6.", C.BYELLOW))

if __name__ == "__main__":
    # Проверить поддержку цветов в Windows
    if sys.platform == "win32":
        os.system("color")  # Включить ANSI в cmd.exe
    main_menu()
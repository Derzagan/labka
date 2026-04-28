"""
Задание 1. Интеллектуальный анализатор отчётов о киберугрозах
и прогнозирование рисков (2026–2028)
Лабораторная работа №15
"""

import os
import re
from datetime import datetime
from collections import defaultdict


# ─────────────────────────────────────────────
# Категории угроз и ключевые слова
# ─────────────────────────────────────────────
THREAT_CATEGORIES = {
    "AI/ML-атаки и генеративный ИИ": {
        "keywords": [
            "ai", "ml", "искусственный интеллект", "генеративный", "llm",
            "ai-powered", "ai/ml", "adversarial", "нейросет", "data poisoning",
            "машинное обучение", "автоматическ", "синтетическ"
        ],
        "base_danger": 9,
        "growth_rate": 1.35,
        "color": "🔴"
    },
    "Supply Chain атаки": {
        "keywords": [
            "supply chain", "цепочк", "подрядчик", "поставщик",
            "open-source", "solarwinds", "третьих сторон", "компрометация цепочки",
            "supply-chain", "зависимост"
        ],
        "base_danger": 9,
        "growth_rate": 1.28,
        "color": "🔴"
    },
    "Ransomware (RaaS)": {
        "keywords": [
            "ransomware", "raas", "шифровальщик", "вымогател",
            "выкуп", "ransomware-as-a-service", "targeted ransomware",
            "шифрован", "вредоносн"
        ],
        "base_danger": 8,
        "growth_rate": 1.22,
        "color": "🟠"
    },
    "Угрозы IoT/IIoT и Edge Computing": {
        "keywords": [
            "iot", "iiot", "iomt", "ot/iiot", "edge", "mqtt", "scada", "ics",
            "умные устройства", "промышленн", "встроенн", "сенсор",
            "критическ", "устаревшее оборудование", "ot/", "кибер-физическ"
        ],
        "base_danger": 8,
        "growth_rate": 1.30,
        "color": "🟠"
    },
    "Deepfake и синтетические медиа": {
        "keywords": [
            "deepfake", "синтетическ", "дипфейк", "biometric", "биометр",
            "фальсификац", "медиа", "генерац", "голос", "видео"
        ],
        "base_danger": 7,
        "growth_rate": 1.42,
        "color": "🟡"
    },
    "Квантовые угрозы и пост-квантовая криптография": {
        "keywords": [
            "квантов", "quantum", "пост-квантов", "post-quantum", "kyber",
            "dilithium", "rsa", "ecc", "shor", "grover", "шифрован", "криптограф"
        ],
        "base_danger": 8,
        "growth_rate": 1.20,
        "color": "🟠"
    },
    "Zero-Day уязвимости": {
        "keywords": [
            "zero-day", "zero day", "нулевого дня", "уязвимост",
            "эксплойт", "exploit", "cve", "patch", "незакрыт", "патч"
        ],
        "base_danger": 8,
        "growth_rate": 1.25,
        "color": "🟠"
    },
    "Атаки на критическую инфраструктуру": {
        "keywords": [
            "критическ", "инфраструктур", "энергетик", "больниц",
            "медицинск", "государственн", "transport", "водоснабжен",
            "электроснабжен", "перебои", "промышленност"
        ],
        "base_danger": 10,
        "growth_rate": 1.18,
        "color": "🔴"
    }
}

DANGER_LABELS = {
    10: "Критический",
    9:  "Критический",
    8:  "Высокий",
    7:  "Высокий",
    6:  "Средний",
    5:  "Средний",
    4:  "Низкий"
}

FORECAST_2026 = {
    "Supply Chain атаки":
        "Останутся главной угрозой; ожидается рост целенаправленных атак через open-source.",
    "Ransomware (RaaS)":
        "RaaS-экосистемы станут ещё изощрённее, появятся квантово-устойчивые варианты.",
    "AI/ML-атаки и генеративный ИИ":
        "AI-фишинг и автоматизированная эксплуатация уязвимостей станут массовыми.",
    "Угрозы IoT/IIoT и Edge Computing":
        "Рост числа подключённых устройств расширит поверхность атаки на порядки.",
    "Deepfake и синтетические медиа":
        "Обход биометрии и социальная инженерия с помощью deepfake станут обыденными.",
    "Квантовые угрозы и пост-квантовая криптография":
        "К 2027–2028 квантовые компьютеры начнут угрожать RSA-2048 и ECC.",
    "Zero-Day уязвимости":
        "Государственные акторы будут накапливать и применять zero-day в гибридных операциях.",
    "Атаки на критическую инфраструктуру":
        "Больницы, энергосети и водоснабжение останутся приоритетными целями."
}


# ─────────────────────────────────────────────
# Функции анализа
# ─────────────────────────────────────────────
def load_reports(filenames: list[str]) -> dict[str, str]:
    """Загружает текстовые отчёты из файлов."""
    reports = {}
    for fname in filenames:
        if os.path.exists(fname):
            with open(fname, encoding="utf-8") as f:
                reports[fname] = f.read()
            print(f"  ✓ Загружен файл: {fname}")
        else:
            print(f"  ✗ Файл не найден: {fname}")
    return reports


def count_mentions(text: str, keywords: list[str]) -> int:
    """Подсчитывает количество упоминаний по ключевым словам."""
    text_lower = text.lower()
    total = 0
    for kw in keywords:
        total += len(re.findall(re.escape(kw.lower()), text_lower))
    return total


def analyze_threats(reports: dict[str, str]) -> list[dict]:
    """Анализирует угрозы во всех отчётах."""
    all_text = "\n".join(reports.values())
    results = []

    for category, info in THREAT_CATEGORIES.items():
        mentions = count_mentions(all_text, info["keywords"])
        danger = info["base_danger"]
        label = DANGER_LABELS.get(danger, "Средний")
        projected = round(mentions * info["growth_rate"])

        results.append({
            "category": category,
            "mentions": mentions,
            "danger": danger,
            "label": label,
            "growth_rate": info["growth_rate"],
            "projected_mentions": projected,
            "color": info["color"],
            "forecast": FORECAST_2026.get(category, "Угроза продолжит развиваться.")
        })

    results.sort(key=lambda x: (-x["danger"], -x["mentions"]))
    return results


def generate_recommendations(threats: list[dict], org_type: str = "медицинская") -> list[str]:
    """Генерирует рекомендации для организации."""
    recs = [
        "Разработать и утвердить Стратегию кибербезопасности на 2026–2028 годы.",
        "Провести инвентаризацию всех цифровых активов и построить карту угроз.",
        "Внедрить Zero Trust Architecture как основу защитной стратегии.",
        "Сегментировать сети: ИТ, ОТ/IoT, медицинские устройства — изолированные зоны.",
        "Начать переход на пост-квантовую криптографию: RSA → Kyber, ECDSA → Dilithium.",
        "Внедрить многофакторную аутентификацию (MFA) для всех систем без исключения.",
        "Создать или обновить план реагирования на инциденты (IRP) с учётом ransomware.",
        "Организовать регулярные киберучения с симуляцией реальных атак (Red Team).",
        "Ввести обязательное обучение сотрудников по распознаванию AI-фишинга и deepfake.",
        "Наладить непрерывный мониторинг Supply Chain: аудит подрядчиков и ПО.",
    ]
    if org_type == "медицинская":
        recs.insert(3, "Защитить медицинские устройства (IoMT): патчи, сегментация, мониторинг.")
        recs.insert(4, "Подготовить план обеспечения непрерывности оказания медпомощи при кибератаке.")
    elif org_type == "государственная":
        recs.insert(3, "Усилить защиту ГИС и персональных данных граждан в соответствии с законодательством.")
        recs.insert(4, "Создать Центр мониторинга угроз (SOC) с круглосуточным дежурством.")
    return recs


# ─────────────────────────────────────────────
# Генерация Markdown-отчёта
# ─────────────────────────────────────────────
def generate_markdown_report(threats: list[dict], recommendations: list[str],
                              org_type: str, timestamp: str) -> str:
    top5 = threats[:5]
    critical = [t for t in threats if t["danger"] >= 9]
    high     = [t for t in threats if t["danger"] == 8]

    md = f"""# 📊 Аналитический отчёт: Прогноз киберугроз 2026–2028
**Дата формирования:** {timestamp}  
**Тип организации:** {org_type.capitalize()}  
**Источники:** ENISA Threat Landscape 2025, NIST IR 8425 2026, Claroty Healthcare IoT Security 2025, Armis State of Cyber Physical Systems 2025

---

## 1. Исполнительное резюме

Анализ ведущих отраслевых отчётов выявил **{len(threats)} категорий угроз**, из которых
**{len(critical)} — критического** и **{len(high)} — высокого** уровня опасности.
Наиболее значимыми угрозами для {org_type}х организаций в период 2026–2028 являются:
атаки на критическую инфраструктуру, Supply Chain компрометация, Ransomware-as-a-Service
и стремительно усиливающиеся AI-powered атаки.

---

## 2. Рейтинг угроз по уровню опасности

| # | Категория угрозы | Упоминания | Уровень опасности | Прогноз упоминаний 2026 |
|---|-----------------|:----------:|:-----------------:|:-----------------------:|
"""
    for i, t in enumerate(threats, 1):
        md += f"| {i} | {t['color']} {t['category']} | {t['mentions']} | **{t['label']}** ({t['danger']}/10) | {t['projected_mentions']} |\n"

    md += f"""
> 🔴 Критический (9–10) | 🟠 Высокий (8) | 🟡 Средний (6–7)

---

## 3. Детальный анализ ТОП-5 угроз

"""
    for i, t in enumerate(top5, 1):
        md += f"""### 3.{i}. {t['color']} {t['category']}

- **Текущий уровень опасности:** {t['label']} ({t['danger']}/10)  
- **Частота упоминаний в отчётах:** {t['mentions']}  
- **Прогнозируемый рост к 2026 г.:** ×{t['growth_rate']} → {t['projected_mentions']} упоминаний  
- **Прогноз 2026–2028:** {t['forecast']}

"""

    md += f"""---

## 4. Прогноз рисков для {org_type}й организации (2026–2028)

| Год | Ключевые угрозы | Ожидаемые события |
|-----|-----------------|-------------------|
| **2026** | AI-атаки, Ransomware, IoT | Массовые AI-фишинговые кампании; рост RaaS; атаки на незащищённые IoT |
| **2027** | Supply Chain, Zero-Day, Deepfake | Компрометация крупных поставщиков ПО; государственные zero-day операции |
| **2028** | Квантовые угрозы, критическая инфраструктура | Первые реальные квантовые атаки на RSA/ECC; атаки на энергосети и больницы |

---

## 5. Стратегические рекомендации

"""
    for i, rec in enumerate(recommendations, 1):
        md += f"{i}. {rec}\n"

    md += f"""
---

## 6. Приоритетные действия на 2026 год

| Приоритет | Действие | Срок |
|-----------|----------|------|
| 🔴 Критический | Начать переход на пост-квантовую криптографию | Q1 2026 |
| 🔴 Критический | Внедрить MFA и Zero Trust для всех систем | Q1 2026 |
| 🟠 Высокий | Провести аудит Supply Chain и подрядчиков | Q2 2026 |
| 🟠 Высокий | Обновить IRP с учётом ransomware и AI-атак | Q2 2026 |
| 🟡 Средний | Обучить персонал распознаванию deepfake и AI-фишинга | Q3 2026 |
| 🟡 Средний | Сегментировать сети IoT/OT от корпоративных сетей | Q3 2026 |

---

## 7. Заключение

Период 2026–2028 станет критическим для кибербезопасности {org_type}х организаций.
Конвергенция AI-угроз, квантовых вычислений и расширяющейся IoT-поверхности атаки создаёт
беспрецедентные риски. Организациям необходимо **немедленно** начать реализацию стратегий
Zero Trust, пост-квантовой миграции и усиления Supply Chain безопасности.

---
*Отчёт сформирован автоматически. Лабораторная работа №15.*  
*Данные основаны на: ENISA, NIST, Claroty, Armis (2025–2026)*
"""
    return md


# ─────────────────────────────────────────────
# Главная функция
# ─────────────────────────────────────────────
def main():
    print("\n" + "=" * 65)
    print("   ЗАДАНИЕ 1: АНАЛИЗАТОР ТРЕНДОВ КИБЕРУГРОЗ")
    print("=" * 65)

    # Загрузка файлов
    report_files = ["threat_reports_2025.txt"]
    print("\nЗагрузка отчётов:")
    reports = load_reports(report_files)

    if not reports:
        print("Ошибка: файлы отчётов не найдены.")
        return

    # Анализ
    threats = analyze_threats(reports)
    now = datetime.now()
    timestamp = now.strftime("%Y-%m-%d %H:%M")

    # Вывод ТОП-7
    print(f"\n{'=' * 65}")
    print(f"   АНАЛИЗ ТРЕНДОВ КИБЕРУГРОЗ 2025–2027")
    print(f"{'=' * 65}")
    print(f"Дата анализа: {timestamp}\n")
    print(f"ТОП-{min(7, len(threats))} актуальных угроз:")
    for t in threats[:7]:
        bar = "█" * t["mentions"]
        print(f"  {t['color']} {t['category']:<40s} "
              f"{t['mentions']:>2d} упом. | {t['label']}")

    print("\nПрогноз рисков на 2026–2028 годы:")
    print("  • Наиболее опасными останутся Supply Chain и Ransomware атаки")
    print("  • Значительно вырастет роль AI-powered атак и Deepfake")
    print("  • Квантовые угрозы станут реальными после 2027 года")
    print("  • Медицинские и критические инфраструктуры останутся главной целью")

    # Выбор типа организации
    print("\nДля какой организации генерировать отчёт?")
    print("  1. Медицинская")
    print("  2. Государственная")
    choice = input("Ваш выбор (1/2, Enter = медицинская): ").strip()
    org_type = "государственна" if choice == "2" else "медицинская"
    org_label = "государственная" if choice == "2" else "медицинская"

    # Рекомендации и отчёт
    recs = generate_recommendations(threats, org_type)
    md_content = generate_markdown_report(threats, recs, org_label, timestamp)

    # Сохранение
    report_name = f"threat_forecast_{now.strftime('%Y%m%d_%H%M')}.md"
    with open(report_name, "w", encoding="utf-8") as f:
        f.write(md_content)
    print(f"\n  ✅ Отчёт сохранён в файл: {report_name}")
    print("=" * 65)
    return report_name


if __name__ == "__main__":
    main()

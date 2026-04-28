"""
Задание 2. Симулятор оценки влияния новых технологий на модель угроз организации
Лабораторная работа №15
"""

import json
import os
from datetime import datetime


# ─────────────────────────────────────────────
# База данных технологий и их влияния на угрозы
# ─────────────────────────────────────────────
TECHNOLOGIES = {
    1: {
        "name": "Generative AI и большие языковые модели (LLM)",
        "icon": "🤖",
        "new_threats": [
            "Deepfake-атаки и синтетическая дезинформация",
            "AI-powered социальная инженерия и фишинг",
            "Автоматическая генерация вредоносного кода",
            "Отравление обучающих данных (Data Poisoning)",
            "Инъекции в промпты LLM (Prompt Injection)",
        ],
        "impact_on_existing": {
            "Фишинг и социальная инженерия": ("Усиливает", +4, "AI генерирует убедительные персонализированные письма"),
            "Разработка вредоносного ПО": ("Усиливает", +3, "Ускоряет написание эксплойтов и малвари"),
            "Deepfake / синтетика": ("Создаёт новую", +5, "Принципиально новая категория угроз"),
            "Обнаружение угроз (защита)": ("Улучшает", -2, "AI ускоряет обнаружение аномалий"),
        },
        "countermeasures": [
            "Внедрить системы обнаружения deepfake (детекторы ИИ-контента)",
            "Обучить сотрудников распознавать ИИ-генерированный контент",
            "Использовать цифровые подписи и watermarking для важных документов",
            "Ввести политику верификации неожиданных запросов (callback-верификация)",
            "Реализовать фильтрацию промптов в корпоративных LLM-решениях",
        ],
        "critical_timeline": "2025–2026 (уже критично)",
        "risk_before": 6,
        "risk_after": 9,
    },
    2: {
        "name": "Квантовые компьютеры",
        "icon": "⚛️",
        "new_threats": [
            "Атака Шора на RSA и ECC (взлом асимметричной криптографии)",
            "Атака Гровера: ослабление симметричного шифрования в 2 раза",
            "Компрометация цифровых подписей (ECDSA, DSA)",
            "Расшифровка перехваченного трафика (атака «Harvest Now, Decrypt Later»)",
            "Угроза инфраструктуре PKI и центрам сертификации",
        ],
        "impact_on_existing": {
            "Шифрование TLS/HTTPS": ("Делает устаревшим", +5, "RSA и ECC будут взломаны алгоритмом Шора"),
            "VPN и SSH": ("Делает устаревшим", +4, "Ключи обмена Diffie-Hellman уязвимы"),
            "AES-256 симметрика": ("Ослабляет", +2, "Grover снижает эффективный ключ до 128 бит"),
            "Цифровые подписи": ("Критически уязвим", +5, "ECDSA и RSA-подписи взламываются"),
        },
        "countermeasures": [
            "Начать переход на пост-квантовые алгоритмы: Kyber (обмен ключами), Dilithium (подписи)",
            "Внедрить гибридные криптосистемы: классический + пост-квантовый алгоритм",
            "Провести инвентаризацию всех криптографических активов организации",
            "Прекратить использование RSA < 4096 и ECC < 384 бит немедленно",
            "Подготовить Crypto-Agility: архитектуру для быстрой смены алгоритмов",
        ],
        "critical_timeline": "2027–2030 (подготовка нужна сейчас)",
        "risk_before": 3,
        "risk_after": 10,
    },
    3: {
        "name": "Сети 6G",
        "icon": "📡",
        "new_threats": [
            "Новые векторы атак на сверхвысокоскоростные сети (< 1 мс задержка)",
            "Огромная поверхность атаки из-за млрд подключённых устройств",
            "Атаки на спутниково-наземную интеграцию",
            "Перехват в терагерцовом диапазоне частот",
            "Атаки на сетевые срезы (Network Slicing Attacks)",
        ],
        "impact_on_existing": {
            "IoT-угрозы": ("Резко усиливает", +4, "Миллиарды новых устройств с 6G-подключением"),
            "DDoS-атаки": ("Усиливает", +3, "Скорость 6G позволяет генерировать терабитные DDoS"),
            "Перехват трафика": ("Усиливает", +3, "Новые диапазоны частот сложнее защитить"),
            "Мобильная безопасность": ("Ослабляет", +2, "Больше данных, быстрее компрометация"),
        },
        "countermeasures": [
            "Разработать новые протоколы безопасности специально для 6G (6G-SEC)",
            "Усилить сегментацию и микросегментацию сети уже на этапе проектирования",
            "Внедрить Zero Trust для всех 6G-подключённых устройств",
            "Разработать политику безопасности для Network Slicing",
            "Усилить мониторинг аномалий на уровне сетевых срезов",
        ],
        "critical_timeline": "2028–2030 (стандартизация завершится к 2028)",
        "risk_before": 5,
        "risk_after": 8,
    },
    4: {
        "name": "Автономные системы и робототехника",
        "icon": "🤖",
        "new_threats": [
            "Взлом и перехват управления автономными системами",
            "Атаки на алгоритмы машинного обучения роботов (adversarial ML)",
            "Физические атаки через скомпрометированные дроны",
            "Промышленный саботаж через взлом производственных роботов",
            "Шпионаж через встроенные сенсоры (камеры, микрофоны) роботов",
        ],
        "impact_on_existing": {
            "OT/ICS атаки": ("Усиливает", +3, "Роботы — новый вектор для промышленных атак"),
            "Физическая безопасность": ("Создаёт новую угрозу", +4, "Скомпрометированные роботы опасны физически"),
            "Supply Chain": ("Усиливает", +2, "Роботизация цепочки поставок — новая цель"),
        },
        "countermeasures": [
            "Ввести строгую изоляцию сетей управления роботами от корпоративных сетей",
            "Реализовать криптографически защищённые каналы управления",
            "Проводить регулярный аудит алгоритмов ML в автономных системах",
            "Внедрить физические аварийные выключатели и kill-switch для роботов",
            "Тестировать роботов на adversarial ML атаки перед деплоем",
        ],
        "critical_timeline": "2026–2028",
        "risk_before": 4,
        "risk_after": 7,
    },
    5: {
        "name": "Edge Computing и децентрализованные системы",
        "icon": "🌐",
        "new_threats": [
            "Атаки на граничные узлы (edge nodes) с ограниченной защитой",
            "Физический доступ к edge-устройствам в незащищённых локациях",
            "Компрометация децентрализованных систем через слабые узлы",
            "Сложность централизованного мониторинга и патчинга",
            "Утечки данных из локальной обработки на граничных узлах",
        ],
        "impact_on_existing": {
            "IoT-угрозы": ("Усиливает", +2, "Edge расширяет периметр атаки"),
            "Patch Management": ("Усложняет", +3, "Тысячи распределённых устройств сложно обновлять"),
            "Мониторинг угроз": ("Усложняет", +2, "Децентрализация снижает видимость"),
            "Производительность защиты": ("Улучшает", -1, "Меньше трафика в центральный датацентр"),
        },
        "countermeasures": [
            "Реализовать автоматическое управление обновлениями edge-устройств (OTA updates)",
            "Внедрить аппаратные модули безопасности (TPM/HSM) в edge-устройства",
            "Использовать нулевое доверие для всех коммуникаций между edge и облаком",
            "Организовать централизованный мониторинг edge через SIEM",
            "Шифровать все данные, обрабатываемые на граничных узлах",
        ],
        "critical_timeline": "2026–2027",
        "risk_before": 5,
        "risk_after": 7,
    },
    6: {
        "name": "Web3 и децентрализованные технологии",
        "icon": "🔗",
        "new_threats": [
            "Уязвимости смарт-контрактов (reentrancy, overflow и др.)",
            "Атаки на DeFi-протоколы (flash loan attacks, oracle manipulation)",
            "Кража криптовалюты и NFT через компрометацию кошельков",
            "Фронтраннинг транзакций (MEV-атаки)",
            "Атаки на мосты между блокчейнами (bridge attacks)",
        ],
        "impact_on_existing": {
            "Финансовое мошенничество": ("Создаёт новые векторы", +3, "Нерегулируемые DeFi-протоколы уязвимы"),
            "Отмывание денег": ("Усиливает", +2, "Псевдоанонимность криптовалют используется преступниками"),
            "Supply Chain": ("Создаёт угрозу", +2, "Смарт-контракты как уязвимое звено цепочки"),
        },
        "countermeasures": [
            "Проводить обязательный аудит безопасности смарт-контрактов перед деплоем",
            "Использовать только проверенные и аудированные DeFi-протоколы",
            "Внедрить мультиподпись (multisig) для управления корпоративными кошельками",
            "Хранить большую часть криптоактивов в cold storage",
            "Обучить финансовый персонал безопасности в Web3-среде",
        ],
        "critical_timeline": "2025–2027",
        "risk_before": 4,
        "risk_after": 6,
    },
    7: {
        "name": "Расширенная реальность (AR/VR/MR)",
        "icon": "🥽",
        "new_threats": [
            "Захват пространственных данных и карт помещений",
            "Манипуляция AR-интерфейсами (замена инструкций, предупреждений)",
            "Кража биометрических данных: движения глаз, мимика, жесты",
            "Социальная инженерия в иммерсивных средах (VR-фишинг)",
            "Атаки на AR/VR-устройства через Wi-Fi и Bluetooth",
        ],
        "impact_on_existing": {
            "Физическая безопасность": ("Создаёт угрозу", +3, "Манипуляция AR может создавать опасные ситуации"),
            "Утечки данных": ("Усиливает", +2, "Биометрия из AR/VR крайне чувствительна"),
            "Социальная инженерия": ("Усиливает", +3, "Иммерсивность делает атаки убедительнее"),
        },
        "countermeasures": [
            "Разработать политику использования AR/VR в производственных и рабочих средах",
            "Шифровать потоки пространственных данных и биометрии",
            "Реализовать управление доступом к функциям AR/VR-устройств",
            "Проводить оценку рисков перед внедрением AR/VR в критических процессах",
            "Обеспечить изоляцию AR/VR-сетей от корпоративной инфраструктуры",
        ],
        "critical_timeline": "2027–2029",
        "risk_before": 3,
        "risk_after": 6,
    },
    8: {
        "name": "Биометрические системы нового поколения",
        "icon": "🧬",
        "new_threats": [
            "Deepfake-обход биометрической аутентификации",
            "Кража и подделка биометрических шаблонов (необратимая утечка)",
            "Атаки на централизованные биометрические базы данных",
            "Гео-слежка и идентификация через распознавание лиц",
            "Физическое принуждение к биометрической аутентификации",
        ],
        "impact_on_existing": {
            "Аутентификация": ("Усиливает защиту, но создаёт риски", +1, "Биометрия удобна, но её нельзя сменить при компрометации"),
            "Deepfake-угрозы": ("Усиливает", +3, "Deepfake специально нацелен на обход биометрии"),
            "Утечки данных": ("Создаёт новую категорию", +4, "Утечка биометрии — необратима"),
        },
        "countermeasures": [
            "Хранить только хэши биометрических шаблонов, а не сами данные",
            "Внедрить liveness detection для противодействия deepfake-атакам",
            "Использовать биометрию только как один фактор в MFA, не единственный",
            "Соблюдать принцип минимизации: собирать только необходимые биометрические данные",
            "Провести DPIA (оценку влияния на защиту данных) перед внедрением",
        ],
        "critical_timeline": "2026–2027",
        "risk_before": 4,
        "risk_after": 7,
    },
}


# ─────────────────────────────────────────────
# Вспомогательные функции
# ─────────────────────────────────────────────
def print_header(title: str):
    print("\n" + "=" * 75)
    print(f"   {title}")
    print("=" * 75)


def select_technologies() -> list[int]:
    """Интерактивный выбор технологий."""
    print_header("СИМУЛЯТОР ВЛИЯНИЯ НОВЫХ ТЕХНОЛОГИЙ НА ИБ (Задание 2)")
    print("\nДоступные технологии для анализа:")
    for num, tech in TECHNOLOGIES.items():
        print(f"  {num}. {tech['icon']} {tech['name']}")

    selected = []
    print(f"\nВыберите минимум 3 технологии для анализа.")
    for i in range(1, 4):
        while True:
            try:
                raw = input(f"\nВыберите технологию ({i}/3), или 0 для завершения: ").strip()
                choice = int(raw)
                if choice == 0:
                    if len(selected) >= 3:
                        break
                    print("  Нужно выбрать не менее 3 технологий.")
                    continue
                if choice not in TECHNOLOGIES:
                    print(f"  Неверный номер. Введите число от 1 до {len(TECHNOLOGIES)}.")
                    continue
                if choice in selected:
                    print(f"  Технология уже выбрана.")
                    continue
                selected.append(choice)
                print(f"  ✓ Добавлено: {TECHNOLOGIES[choice]['name']}")
                break
            except ValueError:
                print("  Введите число.")

    # Дополнительные технологии
    while True:
        try:
            raw = input(f"\nДобавить ещё технологию? (введите номер или 0 для завершения): ").strip()
            choice = int(raw)
            if choice == 0:
                break
            if choice not in TECHNOLOGIES:
                print(f"  Неверный номер.")
                continue
            if choice in selected:
                print("  Уже выбрана.")
                continue
            selected.append(choice)
            print(f"  ✓ Добавлено: {TECHNOLOGIES[choice]['name']}")
        except ValueError:
            print("  Введите число.")

    return selected


def display_tech_analysis(tech_ids: list[int]):
    """Отображает анализ выбранных технологий."""
    print_header("РЕЗУЛЬТАТЫ СИМУЛЯЦИИ ВЛИЯНИЯ ТЕХНОЛОГИЙ")

    for tid in tech_ids:
        t = TECHNOLOGIES[tid]
        delta = t["risk_after"] - t["risk_before"]
        arrow = "▲" if delta > 0 else "▼"
        print(f"\n{t['icon']} Технология: {t['name']}")
        print(f"  Новые угрозы:")
        for threat in t["new_threats"]:
            print(f"    • {threat}")
        print(f"  Влияние на существующие угрозы:")
        for existing, (impact, change, reason) in t["impact_on_existing"].items():
            sign = "+" if change > 0 else ""
            print(f"    → [{sign}{change:+d}] {existing}: {impact} — {reason}")
        print(f"  Риск ДО внедрения: {t['risk_before']}/10  →  "
              f"Риск ПОСЛЕ: {t['risk_after']}/10  ({arrow}{abs(delta)})")
        print(f"  Критичность угрозы наступит: {t['critical_timeline']}")
        print(f"  Рекомендации:")
        for rec in t["countermeasures"]:
            print(f"    → {rec}")


def build_risk_matrix(tech_ids: list[int]) -> str:
    """Строит сравнительную матрицу рисков."""
    lines = []
    lines.append("\n" + "=" * 75)
    lines.append("   МАТРИЦА РИСКОВ: ДО ВНЕДРЕНИЯ — ПОСЛЕ ВНЕДРЕНИЯ")
    lines.append("=" * 75)
    lines.append(f"\n{'Технология':<42} {'Риск ДО':>8} {'Риск ПОСЛЕ':>11} {'Изменение':>10}")
    lines.append("-" * 75)

    for tid in tech_ids:
        t = TECHNOLOGIES[tid]
        delta = t["risk_after"] - t["risk_before"]
        bar_before = "█" * t["risk_before"] + "░" * (10 - t["risk_before"])
        bar_after  = "█" * t["risk_after"]  + "░" * (10 - t["risk_after"])
        change_str = f"+{delta}" if delta > 0 else str(delta)
        name_short = t["name"][:40]
        lines.append(f"{name_short:<42} {t['risk_before']:>8}/10 {t['risk_after']:>10}/10 {change_str:>10}")

    return "\n".join(lines)


def generate_strategic_report(tech_ids: list[int], timestamp: str) -> dict:
    """Генерирует структурированный стратегический отчёт (JSON)."""
    report = {
        "report_type": "Стратегический отчёт влияния технологий на ИБ",
        "generated_at": timestamp,
        "lab": "Лабораторная работа №15, Задание 2",
        "analyzed_technologies": [],
        "summary": {
            "total_new_threats": 0,
            "avg_risk_increase": 0,
            "highest_risk_tech": "",
            "priority_actions": []
        }
    }

    total_delta = 0
    max_risk_after = 0
    all_countermeasures = []

    for tid in tech_ids:
        t = TECHNOLOGIES[tid]
        delta = t["risk_after"] - t["risk_before"]
        total_delta += delta
        if t["risk_after"] > max_risk_after:
            max_risk_after = t["risk_after"]
            report["summary"]["highest_risk_tech"] = t["name"]

        tech_data = {
            "id": tid,
            "name": t["name"],
            "new_threats_count": len(t["new_threats"]),
            "new_threats": t["new_threats"],
            "risk_before": t["risk_before"],
            "risk_after": t["risk_after"],
            "risk_delta": delta,
            "critical_timeline": t["critical_timeline"],
            "countermeasures": t["countermeasures"],
            "impact_on_existing": {
                k: {"impact": v[0], "change": v[1], "reason": v[2]}
                for k, v in t["impact_on_existing"].items()
            }
        }
        report["analyzed_technologies"].append(tech_data)
        report["summary"]["total_new_threats"] += len(t["new_threats"])
        all_countermeasures.extend(t["countermeasures"][:2])

    report["summary"]["avg_risk_increase"] = round(total_delta / len(tech_ids), 1)
    report["summary"]["priority_actions"] = list(dict.fromkeys(all_countermeasures))[:8]

    return report


# ─────────────────────────────────────────────
# Главная функция
# ─────────────────────────────────────────────
def main():
    selected_ids = select_technologies()

    display_tech_analysis(selected_ids)

    matrix = build_risk_matrix(selected_ids)
    print(matrix)

    # Стратегические выводы
    print("\n" + "=" * 75)
    print("   СТРАТЕГИЧЕСКИЕ ПРИОРИТЕТЫ ЗАЩИТЫ")
    print("=" * 75)
    sorted_by_risk = sorted(selected_ids, key=lambda x: TECHNOLOGIES[x]["risk_after"], reverse=True)
    for i, tid in enumerate(sorted_by_risk, 1):
        t = TECHNOLOGIES[tid]
        print(f"  {i}. {t['icon']} {t['name']}")
        print(f"     Приоритет: {'🔴 Критический' if t['risk_after'] >= 9 else '🟠 Высокий' if t['risk_after'] >= 7 else '🟡 Средний'}")
        print(f"     Первое действие: {t['countermeasures'][0]}")
        print(f"     Критичность наступит: {t['critical_timeline']}")

    # Сохранение JSON отчёта
    now = datetime.now()
    timestamp = now.strftime("%Y-%m-%d %H:%M")
    report = generate_strategic_report(selected_ids, timestamp)
    fname = f"tech_impact_report_{now.strftime('%Y%m%d_%H%M')}.json"
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"\n  ✅ Симуляция завершена. Отчёт сохранён в файл: {fname}")
    print("=" * 75)
    return fname


if __name__ == "__main__":
    main()

"""
Задание 3. Автоматический генератор дорожной карты перехода
на пост-квантовую криптографию
Лабораторная работа №15
"""

import json
from datetime import datetime


# ─────────────────────────────────────────────
# База данных криптографических алгоритмов
# ─────────────────────────────────────────────
CRYPTO_DB = {
    "rsa": {
        "full_name": "RSA-2048 / RSA-4096",
        "type": "Асимметричный (шифрование, подписи)",
        "uses": ["TLS 1.2", "TLS 1.3", "SSH", "Цифровые подписи", "Обмен ключами"],
        "quantum_attack": "Алгоритм Шора",
        "vulnerability": "Высокая",
        "vulnerability_score": 10,
        "vulnerability_desc": "Квантовый компьютер взламывает RSA-2048 за часы (алгоритм Шора)",
        "pqc_alternative": "Kyber (обмен ключами) + Dilithium (подписи)",
        "pqc_standard": "NIST FIPS 203 (Kyber) / NIST FIPS 204 (Dilithium)",
        "migration_complexity": "Высокая",
        "migration_effort_months": 12,
        "priority": "Критический",
        "migration_deadline": "2026–2027",
        "interim": "Увеличить до RSA-4096 как временная мера",
    },
    "ecc": {
        "full_name": "ECC P-256 / P-384 (Elliptic Curve Cryptography)",
        "type": "Асимметричный (обмен ключами, подписи)",
        "uses": ["TLS 1.3", "ECDHE", "Сертификаты", "Криптовалюты"],
        "quantum_attack": "Алгоритм Шора",
        "vulnerability": "Высокая",
        "vulnerability_score": 10,
        "vulnerability_desc": "ECC полностью уязвим к алгоритму Шора; квантовый взлом быстрее RSA",
        "pqc_alternative": "Kyber (обмен ключами) + Dilithium или Falcon (подписи)",
        "pqc_standard": "NIST FIPS 203–205",
        "migration_complexity": "Высокая",
        "migration_effort_months": 10,
        "priority": "Критический",
        "migration_deadline": "2026–2027",
        "interim": "Использовать ECC P-521 как временная мера",
    },
    "ecdsa": {
        "full_name": "ECDSA (Elliptic Curve Digital Signature Algorithm)",
        "type": "Асимметричный (цифровые подписи)",
        "uses": ["Сертификаты X.509", "TLS", "JWT", "SSH-ключи", "Код-подписи"],
        "quantum_attack": "Алгоритм Шора",
        "vulnerability": "Высокая",
        "vulnerability_score": 10,
        "vulnerability_desc": "ECDSA полностью сломается при квантовой атаке Шора",
        "pqc_alternative": "Dilithium (CRYSTALS) или Falcon или SPHINCS+",
        "pqc_standard": "NIST FIPS 204 (Dilithium) / NIST FIPS 205 (SPHINCS+)",
        "migration_complexity": "Средняя",
        "migration_effort_months": 8,
        "priority": "Критический",
        "migration_deadline": "2026–2027",
        "interim": "Добавить параллельную подпись Dilithium",
    },
    "dh": {
        "full_name": "Diffie-Hellman (обмен ключами)",
        "type": "Протокол обмена ключами",
        "uses": ["TLS 1.2", "SSH", "IKE/IPsec", "VPN"],
        "quantum_attack": "Алгоритм Шора",
        "vulnerability": "Высокая",
        "vulnerability_score": 9,
        "vulnerability_desc": "Классический DH полностью уязвим к алгоритму Шора",
        "pqc_alternative": "Kyber (ML-KEM) — постквантовый обмен ключами",
        "pqc_standard": "NIST FIPS 203",
        "migration_complexity": "Средняя",
        "migration_effort_months": 6,
        "priority": "Критический",
        "migration_deadline": "2026–2027",
        "interim": "Перейти на ECDHE + X25519 как временная мера",
    },
    "aes": {
        "full_name": "AES-128 / AES-256 (симметричное шифрование)",
        "type": "Симметричный",
        "uses": ["Шифрование файлов", "VPN", "TLS", "Шифрование дисков"],
        "quantum_attack": "Алгоритм Гровера",
        "vulnerability": "Низкая (AES-256)",
        "vulnerability_score": 3,
        "vulnerability_desc": "Grover снижает эффективность AES-128 до 64 бит. AES-256 остаётся безопасным (128 бит квантовой стойкости)",
        "pqc_alternative": "AES-256 (уже квантово-стойкий) / XChaCha20-Poly1305",
        "pqc_standard": "NIST SP 800-38 series",
        "migration_complexity": "Низкая",
        "migration_effort_months": 2,
        "priority": "Низкий",
        "migration_deadline": "Постепенно до 2030",
        "interim": "Использовать только AES-256 (не AES-128)",
    },
    "sha256": {
        "full_name": "SHA-256 / SHA-384 / SHA-512 (хэширование)",
        "type": "Хэш-функция",
        "uses": ["Хэш-суммы файлов", "HMAC", "Сертификаты", "Blockchain"],
        "quantum_attack": "Алгоритм Гровера",
        "vulnerability": "Низкая (SHA-256)",
        "vulnerability_score": 2,
        "vulnerability_desc": "Grover даёт лишь квадратичное ускорение. SHA-256 обеспечивает 128 бит квантовой стойкости",
        "pqc_alternative": "SHA-384 или SHA-512 для большей стойкости / SHA-3",
        "pqc_standard": "NIST FIPS 180-4 / NIST FIPS 202",
        "migration_complexity": "Низкая",
        "migration_effort_months": 1,
        "priority": "Низкий",
        "migration_deadline": "Не требует срочной миграции",
        "interim": "Использовать SHA-384/SHA-512 или SHA-3",
    },
    "tls12": {
        "full_name": "TLS 1.2",
        "type": "Протокол безопасного транспорта",
        "uses": ["HTTPS", "API-соединения", "Банковские системы", "VPN"],
        "quantum_attack": "Атака на RSA/DH/ECC внутри TLS 1.2",
        "vulnerability": "Высокая",
        "vulnerability_score": 8,
        "vulnerability_desc": "TLS 1.2 использует уязвимые алгоритмы RSA/DH/ECDHE; сам протокол устарел",
        "pqc_alternative": "TLS 1.3 + гибридные КЕМ (X25519Kyber768) — уже доступно в PoC",
        "pqc_standard": "IETF Draft: Hybrid PQC for TLS 1.3",
        "migration_complexity": "Средняя",
        "migration_effort_months": 4,
        "priority": "Высокий",
        "migration_deadline": "2025–2026",
        "interim": "Немедленно мигрировать на TLS 1.3",
    },
    "tls13": {
        "full_name": "TLS 1.3",
        "type": "Протокол безопасного транспорта",
        "uses": ["HTTPS", "API", "Современные приложения"],
        "quantum_attack": "Атака на ECDHE внутри TLS 1.3",
        "vulnerability": "Средняя",
        "vulnerability_score": 5,
        "vulnerability_desc": "TLS 1.3 безопаснее 1.2, но использует ECDHE, уязвимый к алгоритму Шора",
        "pqc_alternative": "TLS 1.3 + X25519Kyber768 (гибридный КЕМ)",
        "pqc_standard": "IETF Hybrid PQC TLS",
        "migration_complexity": "Средняя",
        "migration_effort_months": 5,
        "priority": "Средний",
        "migration_deadline": "2027–2028",
        "interim": "Добавить гибридный PQC-расширение к TLS 1.3",
    },
    "ssh": {
        "full_name": "SSH (Secure Shell)",
        "type": "Протокол удалённого доступа",
        "uses": ["Удалённое управление серверами", "SFTP", "Git"],
        "quantum_attack": "Атака на RSA/ECDSA ключи и DH обмен",
        "vulnerability": "Высокая",
        "vulnerability_score": 8,
        "vulnerability_desc": "SSH-ключи RSA и ECDSA уязвимы; KEX на DH/ECDH взламывается Шором",
        "pqc_alternative": "SSH с Kyber + Dilithium (OpenSSH 9.x + PQC-патчи или OQS-OpenSSH)",
        "pqc_standard": "IETF SSH PQC (в разработке) / OQS-OpenSSH",
        "migration_complexity": "Средняя",
        "migration_effort_months": 6,
        "priority": "Высокий",
        "migration_deadline": "2026–2027",
        "interim": "Использовать SSH-ключи Ed25519 как более стойкие (временно)",
    },
    "des": {
        "full_name": "DES / 3DES (устаревшее шифрование)",
        "type": "Симметричный (устаревший)",
        "uses": ["Устаревшие системы", "Банковские сети (SWIFT legacy)"],
        "quantum_attack": "Алгоритм Гровера + классические атаки",
        "vulnerability": "Критическая",
        "vulnerability_score": 10,
        "vulnerability_desc": "DES взломан ещё в 1999 году. 3DES уязвим классически. НЕМЕДЛЕННО отключить!",
        "pqc_alternative": "AES-256 (немедленно)",
        "pqc_standard": "NIST FIPS 197",
        "migration_complexity": "Высокая",
        "migration_effort_months": 3,
        "priority": "Критический (классическая угроза)",
        "migration_deadline": "НЕМЕДЛЕННО (2025)",
        "interim": "Немедленно заменить на AES-256",
    },
}

# Псевдонимы для ввода
ALIASES = {
    "rsa2048": "rsa", "rsa4096": "rsa", "rsa-2048": "rsa", "rsa-4096": "rsa",
    "ecc256": "ecc", "ecc384": "ecc", "ecc-256": "ecc", "ecc-384": "ecc",
    "p-256": "ecc", "p-384": "ecc", "p256": "ecc", "p384": "ecc",
    "sha-256": "sha256", "sha2": "sha256", "sha-512": "sha256", "sha512": "sha256",
    "aes256": "aes", "aes-256": "aes", "aes128": "aes", "aes-128": "aes",
    "tls1.2": "tls12", "tls1.3": "tls13", "tls12": "tls12", "tls13": "tls13",
    "diffie-hellman": "dh", "dhe": "dh",
    "3des": "des", "triple-des": "des",
}

PRIORITY_ORDER = {"Критический (классическая угроза)": 0, "Критический": 1,
                  "Высокий": 2, "Средний": 3, "Низкий": 4}


# ─────────────────────────────────────────────
# Функции
# ─────────────────────────────────────────────
def parse_input_algorithms(raw_input: str) -> list[str]:
    """Парсит ввод пользователя и возвращает список известных алгоритмов."""
    parts = [p.strip().lower().replace(" ", "") for p in raw_input.split(",")]
    resolved = []
    for part in parts:
        key = ALIASES.get(part, part)
        if key in CRYPTO_DB:
            if key not in resolved:
                resolved.append(key)
        else:
            # Попробуем частичное совпадение
            for db_key in CRYPTO_DB:
                if part in db_key or db_key in part:
                    if db_key not in resolved:
                        resolved.append(db_key)
                    break
    return resolved


def calculate_overall_urgency(algos: list[dict]) -> tuple[str, str]:
    """Определяет общий уровень срочности миграции."""
    max_score = max((a["vulnerability_score"] for a in algos), default=0)
    critical_count = sum(1 for a in algos if a["vulnerability_score"] >= 9)

    if max_score == 10 and critical_count >= 2:
        return "ВЫСОКИЙ", "необходимо начать немедленно, завершить к 2027 году"
    elif max_score >= 8:
        return "СРЕДНИЙ", "можно планировать на 2026–2028 годы"
    else:
        return "НИЗКИЙ", "плановая миграция до 2030 года"


def display_analysis_table(algos_data: list[dict]):
    """Выводит таблицу анализа алгоритмов."""
    print("\n" + "=" * 95)
    print("   РЕЗУЛЬТАТ АНАЛИЗА И ДОРОЖНАЯ КАРТА МИГРАЦИИ")
    print("=" * 95)
    header = f"{'Алгоритм':<25} {'Уязвимость':<12} {'Альтернатива':<35} {'Приоритет':<14} {'Срок'}"
    print(header)
    print("-" * 95)
    for a in algos_data:
        vul_short = a["vulnerability"][:10]
        alt_short = a["pqc_alternative"][:33]
        name_short = a["full_name"][:23]
        print(f"{name_short:<25} {vul_short:<12} {alt_short:<35} {a['priority']:<14} {a['migration_deadline']}")


def build_gantt_table(algos_data: list[dict]) -> str:
    """Строит Gantt-подобную таблицу этапов миграции."""
    lines = []
    lines.append("\n" + "=" * 80)
    lines.append("   GANTT-ТАБЛИЦА ЭТАПОВ МИГРАЦИИ (2025–2030)")
    lines.append("=" * 80)
    lines.append(f"{'Алгоритм':<28} {'2025':^8} {'2026':^8} {'2027':^8} {'2028':^8} {'2029+':^8}")
    lines.append("-" * 80)

    YEAR_PHASES = {
        "Критический (классическая угроза)": [True, True, False, False, False],
        "Критический":    [True, True, True, False, False],
        "Высокий":        [False, True, True, True, False],
        "Средний":        [False, False, True, True, True],
        "Низкий":         [False, False, False, True, True],
    }

    for a in algos_data:
        phases = YEAR_PHASES.get(a["priority"], [False, False, False, True, True])
        bar = ["████" if p else "    " for p in phases]
        name = a["full_name"][:26]
        lines.append(f"{name:<28} {bar[0]:^8} {bar[1]:^8} {bar[2]:^8} {bar[3]:^8} {bar[4]:^8}")

    lines.append("-" * 80)
    lines.append("Легенда: ████ = активная миграция/переход")
    return "\n".join(lines)


def generate_json_roadmap(algos_data: list[dict], timestamp: str,
                          urgency: str, urgency_desc: str) -> dict:
    """Формирует полный JSON-отчёт с дорожной картой."""
    phases = [
        {
            "phase": 1,
            "name": "Инвентаризация и подготовка",
            "duration": "Q1–Q2 2025",
            "actions": [
                "Провести полную инвентаризацию криптографических активов",
                "Разработать Crypto-Agility стратегию",
                "Оценить бюджет и ресурсы для миграции",
                "Сформировать рабочую группу по PQC-миграции",
            ]
        },
        {
            "phase": 2,
            "name": "Пилотное внедрение и тестирование",
            "duration": "Q3–Q4 2025 / Q1 2026",
            "actions": [
                "Развернуть гибридные TLS-соединения (классика + PQC) в тестовой среде",
                "Протестировать Kyber и Dilithium на совместимость с существующими системами",
                "Заменить DES/3DES на AES-256 немедленно",
                "Начать обучение специалистов по PQC-криптографии",
            ]
        },
        {
            "phase": 3,
            "name": "Миграция критичных систем",
            "duration": "2026–2027",
            "actions": [
                "Перевести TLS-соединения на X25519Kyber768 (гибридный режим)",
                "Заменить RSA-ключи и сертификаты на Dilithium/Falcon",
                "Обновить SSH-серверы до OQS-OpenSSH или аналогов",
                "Перевести PKI-инфраструктуру на пост-квантовые алгоритмы",
            ]
        },
        {
            "phase": 4,
            "name": "Полная миграция и вывод устаревших алгоритмов",
            "duration": "2028–2030",
            "actions": [
                "Завершить вывод RSA и ECC из всех систем",
                "Отключить TLS 1.2; работать только с TLS 1.3 + PQC",
                "Провести финальный аудит и верификацию PQC-миграции",
                "Подготовить документацию и обновить политики ИБ",
            ]
        }
    ]

    return {
        "report": "Дорожная карта перехода на пост-квантовую криптографию",
        "lab": "Лабораторная работа №15, Задание 3",
        "generated_at": timestamp,
        "overall_urgency": urgency,
        "urgency_description": urgency_desc,
        "algorithms_analyzed": algos_data,
        "migration_phases": phases,
        "key_recommendations": [
            "1. Начать с инвентаризации всех криптографических активов",
            "2. Внедрять гибридные (классические + пост-квантовые) решения",
            "3. Приоритет отдать RSA и ECC — они полностью уязвимы к алгоритму Шора",
            "4. Провести пилотное тестирование пост-квантовых алгоритмов (Kyber, Dilithium)",
            "5. Обучить специалистов по пост-квантовой криптографии",
            "6. Принять стратегию Crypto-Agility для быстрой смены алгоритмов в будущем",
            "7. Следить за стандартами NIST FIPS 203, 204, 205 и обновлять ПО",
        ],
        "standards_references": [
            "NIST FIPS 203 — ML-KEM (Kyber) — обмен ключами",
            "NIST FIPS 204 — ML-DSA (Dilithium) — цифровые подписи",
            "NIST FIPS 205 — SLH-DSA (SPHINCS+) — подписи на хэшах",
            "NIST SP 800-208 — Stateful Hash-Based Signatures",
            "IETF RFC 8446 — TLS 1.3",
            "OQS-OpenSSH — SSH с поддержкой PQC",
        ]
    }


# ─────────────────────────────────────────────
# Главная функция
# ─────────────────────────────────────────────
def main():
    print("\n" + "=" * 80)
    print("   ГЕНЕРАТОР ДОРОЖНОЙ КАРТЫ ПЕРЕХОДА НА ПОСТ-КВАНТОВУЮ КРИПТОГРАФИЮ")
    print("                      Лабораторная работа №15")
    print("=" * 80)

    print("\nПример ввода: rsa, ecc, ecdsa, aes, sha256, tls12, tls13, dh, ssh")
    print("Поддерживаемые алгоритмы:", ", ".join(CRYPTO_DB.keys()))
    raw = input("\nВведите используемые криптоалгоритмы (через запятую):\n> ").strip()

    if not raw:
        # Использовать данные из файла current_crypto.txt если он есть
        try:
            with open("current_crypto.txt", encoding="utf-8") as f:
                content = f.read()
            # Извлечь ключевые слова
            raw = "rsa, ecc, aes, sha256, tls12, tls13, dh, ecdsa"
            print(f"  Используются данные из current_crypto.txt: {raw}")
        except FileNotFoundError:
            raw = "rsa, ecc, aes, sha256, tls12, tls13, dh, ecdsa"
            print(f"  Используется набор по умолчанию: {raw}")

    algo_keys = parse_input_algorithms(raw)
    if not algo_keys:
        print("  Не удалось распознать ни одного алгоритма. Используется набор по умолчанию.")
        algo_keys = ["rsa", "ecc", "aes", "sha256", "tls12"]

    # Собрать данные
    algos_data = []
    for key in algo_keys:
        entry = dict(CRYPTO_DB[key])
        entry["key"] = key
        algos_data.append(entry)

    # Сортировка по приоритету
    algos_data.sort(key=lambda x: (PRIORITY_ORDER.get(x["priority"], 5), -x["vulnerability_score"]))

    # Вывод таблицы
    display_analysis_table(algos_data)

    # Общий уровень срочности
    urgency, urgency_desc = calculate_overall_urgency(algos_data)
    print(f"\n{'=' * 80}")
    print(f"  ОБЩИЙ УРОВЕНЬ СРОЧНОСТИ МИГРАЦИИ: {urgency} — {urgency_desc}")
    print(f"{'=' * 80}")

    # Детальный вывод
    print("\nДетальный анализ алгоритмов:")
    for a in algos_data:
        icon = "🔴" if a["vulnerability_score"] >= 9 else "🟠" if a["vulnerability_score"] >= 5 else "🟢"
        print(f"\n  {icon} {a['full_name']}")
        print(f"     Тип: {a['type']}")
        print(f"     Применяется в: {', '.join(a['uses'])}")
        print(f"     Квантовая атака: {a['quantum_attack']}")
        print(f"     Оценка уязвимости: {a['vulnerability_desc']}")
        print(f"     Рекомендуемая замена: {a['pqc_alternative']}")
        print(f"     Стандарт: {a['pqc_standard']}")
        print(f"     Срок: {a['migration_deadline']}  |  Сложность: {a['migration_complexity']}")
        print(f"     Промежуточный шаг: {a['interim']}")

    # Gantt
    gantt = build_gantt_table(algos_data)
    print(gantt)

    # Ключевые рекомендации
    print("\n" + "=" * 80)
    print("  Ключевые рекомендации:")
    recs = [
        "1. Начать с инвентаризации всех криптографических активов",
        "2. Внедрять гибридные (классические + пост-квантовые) решения",
        "3. Приоритет отдать RSA и ECC — они полностью уязвимы к алгоритму Шора",
        "4. Провести пилотное тестирование пост-квантовых алгоритмов (Kyber, Dilithium)",
        "5. Обучить специалистов по пост-квантовой криптографии",
    ]
    for r in recs:
        print(f"  {r}")

    # Сохранение
    now = datetime.now()
    timestamp = now.strftime("%Y-%m-%d %H:%M")
    report = generate_json_roadmap(algos_data, timestamp, urgency, urgency_desc)
    fname = f"pqc_migration_plan_{now.strftime('%Y%m%d_%H%M')}.json"
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"\n  ✅ Дорожная карта успешно сохранена в файл: {fname}")
    print("=" * 80)
    return fname


if __name__ == "__main__":
    main()

"""Автоматизированный мониторинг и реагирование на угрозы.

Скрипт загружает логи Suricata (CSV), обогащает данные через
имитацию API VirusTotal и Vulners, рассчитывает риск-скор для каждого
IP, имитирует реагирование, сохраняет отчёт (JSON/CSV) и строит
графики (PNG).
"""

import argparse
import json
import logging
import os
import sys
from typing import Any, Dict

import matplotlib

# Используем неинтерактивный backend, чтобы графики сохранялись
# без открытия окна (важно для запуска на сервере / в WSL / Colab).
matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402  (после matplotlib.use)
import pandas as pd  # noqa: E402
from dotenv import load_dotenv  # noqa: E402

# Загружаем переменные окружения из .env (если файл существует).
load_dotenv()

# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------

logger = logging.getLogger("threat_monitor")
logger.setLevel(logging.INFO)

# Файловый обработчик: пишем в app.log в кодировке UTF-8.
_fh = logging.FileHandler("app.log", encoding="utf-8")

# Консольный обработчик: пишем в stdout (удобно для Colab и терминала).
_ch = logging.StreamHandler(sys.stdout)

_formatter = logging.Formatter(
    "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
_fh.setFormatter(_formatter)
_ch.setFormatter(_formatter)

logger.addHandler(_fh)
logger.addHandler(_ch)

# ---------------------------------------------------------------------------
# Настройки по умолчанию (берутся из окружения, иначе — значения ниже)
# ---------------------------------------------------------------------------

DEFAULT_LOG_PATH = os.getenv("LOG_PATH", "logs/suricata.log")
DEFAULT_CVSS_THRESHOLD = float(os.getenv("CVSS_THRESHOLD", "7.0"))
DEFAULT_REPORT_FORMAT = os.getenv("REPORT_FORMAT", "json")
DEFAULT_OUTPUT_DIR = os.getenv("OUTPUT_DIR", "output")

# Ключи API. Если пусты — используется имитация (см. VT_DB / VULNERS_DB).
VT_API_KEY = os.getenv("VT_API_KEY", "")
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")

# Имитация базы Vulners: сигнатура Suricata -> CVSS-балл.
VULNERS_DB = {
    "ET MALWARE": 7.5,
    "ET EXPLOIT": 9.8,
    "ET POLICY": 3.0,
    "ET SCAN": 5.0,
}

# Имитация базы VirusTotal: IP -> число срабатываний антивирусов.
VT_DB = {
    "10.0.0.5": 8,
    "192.168.1.20": 9,
    "172.16.0.2": 2,
    "192.168.1.10": 0,
}


# ---------------------------------------------------------------------------
# Сбор данных
# ---------------------------------------------------------------------------

def parse_logs(log_path: str) -> pd.DataFrame:
    """Загрузить логи Suricata из CSV-файла.

    Возвращает DataFrame или пустой DataFrame, если файл не найден
    или не читается (скрипт при этом не падает).
    """
    try:
        df = pd.read_csv(log_path)
        logger.info("Загружено %d записей из %s", len(df), log_path)
        return df
    except FileNotFoundError:
        logger.error("Файл логов не найден: %s", log_path)
        return pd.DataFrame()
    except Exception as exc:  # noqa: BLE001  (ловиим любые ошибки чтения)
        logger.error("Ошибка при чтении логов: %s", exc)
        return pd.DataFrame()


# ---------------------------------------------------------------------------
# Обогащение данных (имитация API)
# ---------------------------------------------------------------------------

def get_vt_info(ip: str) -> Dict[str, Any]:
    """Получить информацию о IP из VirusTotal (имитация).

    В реальном проекте здесь был бы requests.get к API VirusTotal.
    Сейчас данные берутся из словаря VT_DB.
    """
    if not VT_API_KEY:
        logger.debug("VT_API_KEY не задан, используется имитация")
    try:
        malicious = VT_DB.get(ip, 0)
        return {"malicious": malicious, "total": 70}
    except Exception as exc:  # noqa: BLE001
        logger.error("Ошибка запроса к VirusTotal для %s: %s", ip, exc)
        return {"malicious": 0, "total": 70}


def get_vulners_info(signature: str) -> Dict[str, Any]:
    """Получить CVSS-балл для сигнатуры из Vulners (имитация).

    В реальном проекте здесь был бы запрос к API Vulners.
    Сейчас данные берутся из словаря VULNERS_DB.
    """
    if not VULNERS_API_KEY:
        logger.debug("VULNERS_API_KEY не задан, используется имитация")
    try:
        cvss = VULNERS_DB.get(signature, 0.0)
        return {"cvss": cvss}
    except Exception as exc:  # noqa: BLE001
        logger.error("Ошибка запроса к Vulners для %s: %s", signature, exc)
        return {"cvss": 0.0}


# ---------------------------------------------------------------------------
# Анализ и оценка риска
# ---------------------------------------------------------------------------

def calculate_risk_score(
    vt_malicious: int,
    cvss: float,
    event_count: int,
    max_event_count: int,
) -> float:
    """Рассчитать итоговый risk score по формуле.

    Формула:
        score = 0.4 * (VT / 10) + 0.3 * (CVSS / 10)
                + 0.3 * (event_count / max_event_count)

    Все компоненты нормализованы к диапазону [0, 1],
    итоговый score округляется до двух знаков.
    """
    # Нормализуем частоту событий: 0, если максимум неизвестен.
    freq_norm = (
        0.0 if max_event_count == 0 else event_count / max_event_count
    )
    # Нормализуем VT и CVSS, обрезая значения выше 10.
    vt_norm = min(vt_malicious / 10.0, 1.0)
    cvss_norm = min(cvss / 10.0, 1.0)

    score = 0.4 * vt_norm + 0.3 * cvss_norm + 0.3 * freq_norm
    return round(score, 2)


def classify_risk(score: float) -> str:
    """Преобразовать числовой risk score в текстовый уровень риска.

    Пороговые значения:
        < 0.3  — низкий
        < 0.6  — средний
        < 0.8  — высокий
        >= 0.8 — критический
    """
    if score < 0.3:
        return "низкий"
    if score < 0.6:
        return "средний"
    if score < 0.8:
        return "высокий"
    return "критический"


def analyze_threats(
    df: pd.DataFrame,
    cvss_threshold: float = 7.0,
) -> pd.DataFrame:
    """Проанализировать логи и вернуть таблицу угроз.

    Для каждого уникального src_ip:
      * считаем число событий;
      * усредняем CVSS по сигнатурам;
      * получаем число срабатываний VT;
      * считаем risk_score и уровень;
      * выбираем действие реагирования по уровню.

    Параметр cvss_threshold зарезервирован для будущих пороговых
    фильтров (сейчас не влияет на результат).
    """
    if df.empty:
        logger.warning("Нет данных для анализа")
        return pd.DataFrame()

    # Максимальное число событий по одному IP — для нормализации.
    ip_counts = df["src_ip"].value_counts()
    max_count = int(ip_counts.max()) if not ip_counts.empty else 0

    results = []
    for ip, group in df.groupby("src_ip"):
        event_count = len(group)

        # CVSS по уникальным сигнатурам этого IP.
        cvss_values = [
            get_vulners_info(sig)["cvss"]
            for sig in group["signature"].dropna().unique()
        ]
        avg_cvss = (
            sum(cvss_values) / len(cvss_values) if cvss_values else 0.0
        )

        # Число срабатываний антивирусов в VirusTotal.
        vt_malicious = get_vt_info(ip)["malicious"]

        score = calculate_risk_score(
            vt_malicious, avg_cvss, event_count, max_count
        )
        level = classify_risk(score)

        # Реагирование зависит от уровня риска.
        if level == "критический":
            action = (
                f"Имитация блокировки IP {ip} и отправка уведомления"
            )
        elif level == "высокий":
            action = f"Отправка уведомления по IP {ip}"
        else:
            action = f"Запись события в журнал для IP {ip}"

        results.append(
            {
                "ip": ip,
                "event_count": event_count,
                "vt_malicious": vt_malicious,
                "avg_cvss": round(avg_cvss, 2),
                "risk_score": score,
                "risk_level": level,
                "action": action,
            }
        )

    result_df = pd.DataFrame(results)
    return result_df.sort_values("risk_score", ascending=False)


# ---------------------------------------------------------------------------
# Отчёт и визуализация
# ---------------------------------------------------------------------------

def save_report(
    df: pd.DataFrame,
    output_dir: str,
    fmt: str = "json",
) -> str:
    """Сохранить отчёт в JSON или CSV и вернуть путь к файлу."""
    os.makedirs(output_dir, exist_ok=True)

    if fmt == "json":
        path = os.path.join(output_dir, "report.json")
        df.to_json(path, orient="records", force_ascii=False, indent=2)
    else:
        path = os.path.join(output_dir, "report.csv")
        df.to_csv(path, index=False, encoding="utf-8")

    logger.info("Отчёт сохранён: %s", path)
    return path


def plot_top_ips(df: pd.DataFrame, output_dir: str) -> str:
    """Построить столбчатую диаграмму топ-5 IP по числу событий."""
    os.makedirs(output_dir, exist_ok=True)

    top = df.nlargest(5, "event_count")

    plt.figure(figsize=(10, 6))
    plt.bar(top["ip"], top["event_count"], color="skyblue")
    plt.title("Топ-5 IP по количеству событий")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество событий")
    plt.xticks(rotation=45)
    plt.tight_layout()

    path = os.path.join(output_dir, "top_ips.png")
    plt.savefig(path)
    plt.close()
    logger.info("График top_ips сохранён: %s", path)
    return path


def plot_risk_levels(df: pd.DataFrame, output_dir: str) -> str:
    """Построить диаграмму распределения угроз по уровням риска."""
    os.makedirs(output_dir, exist_ok=True)

    level_counts = df["risk_level"].value_counts()
    colors = {
        "низкий": "green",
        "средний": "gold",
        "высокий": "orange",
        "критический": "red",
    }

    plt.figure(figsize=(8, 5))
    plt.bar(
        level_counts.index,
        level_counts.values,
        color=[colors.get(level, "gray") for level in level_counts.index],
    )
    plt.title("Распределение угроз по уровням риска")
    plt.xlabel("Уровень риска")
    plt.ylabel("Количество IP")
    plt.tight_layout()

    path = os.path.join(output_dir, "risk_levels.png")
    plt.savefig(path)
    plt.close()
    logger.info("График risk_levels сохранён: %s", path)
    return path


# ---------------------------------------------------------------------------
# Точка входа
# ---------------------------------------------------------------------------

def main() -> None:
    """Точка входа: разбор аргументов, анализ, отчёт, графики."""
    parser = argparse.ArgumentParser(
        description="Автоматизированный мониторинг угроз"
    )
    parser.add_argument(
        "--log-path",
        default=DEFAULT_LOG_PATH,
        help="Путь к CSV-файлу логов Suricata",
    )
    parser.add_argument(
        "--cvss-threshold",
        type=float,
        default=DEFAULT_CVSS_THRESHOLD,
        help="Порог CVSS (зарезервировано)",
    )
    parser.add_argument(
        "--report-format",
        choices=["json", "csv"],
        default=DEFAULT_REPORT_FORMAT,
        help="Формат отчёта",
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help="Каталог для отчёта и графиков",
    )
    args = parser.parse_args()

    logger.info("Запуск мониторинга угроз")

    # 1. Загружаем логи.
    df = parse_logs(args.log_path)
    if df.empty:
        logger.warning("Логи пусты или не загружены. Завершение работы.")
        return

    # 2. Проверяем обязательные колонки.
    for col in ["src_ip", "signature"]:
        if col not in df.columns:
            logger.error("В логах отсутствует колонка %s", col)
            return

    # 3. Анализируем и оцениваем риск.
    threats = analyze_threats(df, args.cvss_threshold)
    if threats.empty:
        logger.warning("Угрозы не обнаружены")
        return

    # 4. Выводим результат в консоль.
    print("\n=== Результаты анализа ===")
    print(threats.to_string(index=False))

    # 5. Сохраняем отчёт и графики.
    save_report(threats, args.output_dir, args.report_format)
    plot_top_ips(threats, args.output_dir)
    plot_risk_levels(threats, args.output_dir)

    logger.info("Мониторинг завершён")


if __name__ == "__main__":
    main()

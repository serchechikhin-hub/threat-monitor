import os
import sys
import json
import logging
import argparse
from typing import Dict, Any

import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger('threat_monitor')
logger.setLevel(logging.INFO)
fh = logging.FileHandler('app.log', encoding='utf-8')
ch = logging.StreamHandler(sys.stdout)
formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
fh.setFormatter(formatter)
ch.setFormatter(formatter)
logger.addHandler(fh)
logger.addHandler(ch)

DEFAULT_LOG_PATH = os.getenv('LOG_PATH', 'logs/suricata.log')
DEFAULT_CVSS_THRESHOLD = float(os.getenv('CVSS_THRESHOLD', '7.0'))
DEFAULT_REPORT_FORMAT = os.getenv('REPORT_FORMAT', 'json')
DEFAULT_OUTPUT_DIR = os.getenv('OUTPUT_DIR', 'output')
VT_API_KEY = os.getenv('VT_API_KEY', '')
VULNERS_API_KEY = os.getenv('VULNERS_API_KEY', '')

VULNERS_DB = {
    'ET MALWARE': 7.5,
    'ET EXPLOIT': 9.8,
    'ET POLICY': 3.0,
    'ET SCAN': 5.0,
}

VT_DB = {
    '10.0.0.5': 8,
    '192.168.1.20': 9,
    '172.16.0.2': 2,
    '192.168.1.10': 0,
}


def parse_logs(log_path: str) -> pd.DataFrame:
    try:
        df = pd.read_csv(log_path)
        logger.info(f"Загружено {len(df)} записей из {log_path}")
        return df
    except FileNotFoundError:
        logger.error(f"Файл логов не найден: {log_path}")
        return pd.DataFrame()
    except Exception as e:
        logger.error(f"Ошибка при чтении логов: {e}")
        return pd.DataFrame()


def get_vt_info(ip: str) -> Dict[str, Any]:
    if not VT_API_KEY:
        logger.debug("VT_API_KEY не задан, используется имитация")
    try:
        malicious = VT_DB.get(ip, 0)
        return {'malicious': malicious, 'total': 70}
    except Exception as e:
        logger.error(f"Ошибка запроса к VirusTotal для {ip}: {e}")
        return {'malicious': 0, 'total': 70}


def get_vulners_info(signature: str) -> Dict[str, Any]:
    if not VULNERS_API_KEY:
        logger.debug("VULNERS_API_KEY не задан, используется имитация")
    try:
        cvss = VULNERS_DB.get(signature, 0.0)
        return {'cvss': cvss}
    except Exception as e:
        logger.error(f"Ошибка запроса к Vulners для {signature}: {e}")
        return {'cvss': 0.0}


def calculate_risk_score(vt_malicious: int, cvss: float,
                         event_count: int, max_event_count: int) -> float:
    """Risk score = 0.4*(VT/10) + 0.3*(CVSS/10) + 0.3*(частота/макс.частота)."""
    freq_norm = 0.0 if max_event_count == 0 else event_count / max_event_count
    vt_norm = min(vt_malicious / 10.0, 1.0)
    cvss_norm = min(cvss / 10.0, 1.0)
    score = 0.4 * vt_norm + 0.3 * cvss_norm + 0.3 * freq_norm
    return round(score, 2)


def classify_risk(score: float) -> str:
    if score < 0.3:
        return 'низкий'
    elif score < 0.6:
        return 'средний'
    elif score < 0.8:
        return 'высокий'
    else:
        return 'критический'


def analyze_threats(df: pd.DataFrame, cvss_threshold: float = 7.0) -> pd.DataFrame:
    if df.empty:
        logger.warning("Нет данных для анализа")
        return pd.DataFrame()
    ip_counts = df['src_ip'].value_counts()
    max_count = int(ip_counts.max()) if not ip_counts.empty else 0
    results = []
    for ip, group in df.groupby('src_ip'):
        event_count = len(group)
        cvss_values = [get_vulners_info(sig)['cvss']
                       for sig in group['signature'].dropna().unique()]
        avg_cvss = sum(cvss_values) / len(cvss_values) if cvss_values else 0.0
        vt_malicious = get_vt_info(ip)['malicious']
        score = calculate_risk_score(vt_malicious, avg_cvss, event_count, max_count)
        level = classify_risk(score)
        if level == 'критический':
            action = f"Имитация блокировки IP {ip} и отправка уведомления"
        elif level == 'высокий':
            action = f"Отправка уведомления по IP {ip}"
        else:
            action = f"Запись события в журнал для IP {ip}"
        results.append({
            'ip': ip,
            'event_count': event_count,
            'vt_malicious': vt_malicious,
            'avg_cvss': round(avg_cvss, 2),
            'risk_score': score,
            'risk_level': level,
            'action': action
        })
    result_df = pd.DataFrame(results)
    return result_df.sort_values('risk_score', ascending=False)


def save_report(df: pd.DataFrame, output_dir: str, fmt: str = 'json') -> str:
    os.makedirs(output_dir, exist_ok=True)
    if fmt == 'json':
        path = os.path.join(output_dir, 'report.json')
        df.to_json(path, orient='records', force_ascii=False, indent=2)
    else:
        path = os.path.join(output_dir, 'report.csv')
        df.to_csv(path, index=False, encoding='utf-8')
    logger.info(f"Отчёт сохранён: {path}")
    return path


def plot_top_ips(df: pd.DataFrame, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    top = df.nlargest(5, 'event_count')
    plt.figure(figsize=(10, 6))
    plt.bar(top['ip'], top['event_count'], color='skyblue')
    plt.title('Топ-5 IP по количеству событий')
    plt.xlabel('IP-адрес')
    plt.ylabel('Количество событий')
    plt.xticks(rotation=45)
    plt.tight_layout()
    path = os.path.join(output_dir, 'top_ips.png')
    plt.savefig(path)
    plt.close()
    logger.info(f"График top_ips сохранён: {path}")
    return path


def plot_risk_levels(df: pd.DataFrame, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    level_counts = df['risk_level'].value_counts()
    colors = {'низкий': 'green', 'средний': 'gold',
              'высокий': 'orange', 'критический': 'red'}
    plt.figure(figsize=(8, 5))
    plt.bar(level_counts.index, level_counts.values,
            color=[colors.get(x, 'gray') for x in level_counts.index])
    plt.title('Распределение угроз по уровням риска')
    plt.xlabel('Уровень риска')
    plt.ylabel('Количество IP')
    plt.tight_layout()
    path = os.path.join(output_dir, 'risk_levels.png')
    plt.savefig(path)
    plt.close()
    logger.info(f"График risk_levels сохранён: {path}")
    return path


def main():
    parser = argparse.ArgumentParser(description='Автоматизированный мониторинг угроз')
    parser.add_argument('--log-path', default=DEFAULT_LOG_PATH)
    parser.add_argument('--cvss-threshold', type=float, default=DEFAULT_CVSS_THRESHOLD)
    parser.add_argument('--report-format', choices=['json', 'csv'], default=DEFAULT_REPORT_FORMAT)
    parser.add_argument('--output-dir', default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    logger.info("Запуск мониторинга угроз")
    df = parse_logs(args.log_path)
    if df.empty:
        logger.warning("Логи пусты или не загружены. Завершение работы.")
        return

    for col in ['src_ip', 'signature']:
        if col not in df.columns:
            logger.error(f"В логах отсутствует колонка {col}")
            return

    threats = analyze_threats(df, args.cvss_threshold)
    if threats.empty:
        logger.warning("Угрозы не обнаружены")
        return

    print("\n=== Результаты анализа ===")
    print(threats.to_string(index=False))

    save_report(threats, args.output_dir, args.report_format)
    plot_top_ips(threats, args.output_dir)
    plot_risk_levels(threats, args.output_dir)
    logger.info("Мониторинг завершён")


if __name__ == '__main__':
    main()

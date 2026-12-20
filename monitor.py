"""Мониторинг срабатываний Suricata с проверкой репутации IP."""
import os
import argparse
import json
import logging
from ipaddress import ip_address
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

from demo_api import demo_server

VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
LEVELS = ["Низкий", "Средний", "Высокий", "Критический"]
ACTIONS = ["Запись в журнал", "Предупреждение", "Уведомление",
           "Уведомление и имитация блокировки"]
COLORS = ["#18786F", "#3874AD", "#D88724", "#B83949"]


def read_alerts(path):
    """В EVE JSON каждое событие занимает одну строку."""
    addresses = []
    skipped = 0
    try:
        with open(path, "rb") as file:
            for number, line in enumerate(file, 1):
                try:
                    event = json.loads(line)
                    if event["event_type"] == "alert":
                        addresses.append(str(ip_address(str(event["src_ip"]))))
                except (ValueError, KeyError, TypeError):
                    skipped += 1
                    logging.warning("Пропущена строка %d", number)
    except OSError as error:
        logging.warning("Ошибка чтения логов: %s", error)
        return addresses, "error"
    return addresses, "partial" if skipped else "ok"


def get_stats(ips, url, key, timeout):
    stats = {}
    headers = {"x-apikey": key} if key else {}
    for ip in ips:
        if url == VT_URL and not ip_address(ip).is_global:
            logging.warning("Непубличный IP пропущен: %s", ip)
            continue
        try:
            response = requests.get(url + ip, headers=headers, timeout=timeout,
                                    allow_redirects=False)
            if response.status_code in (401, 403, 429):
                logging.warning("HTTP %s. Опрос остановлен", response.status_code)
                break
            response.raise_for_status()
            data = response.json()["data"]
            hits = data["attributes"]["last_analysis_stats"]["malicious"]
            if data["id"] != ip or type(hits) is not int or hits < 0:
                raise ValueError
            stats[ip] = hits
        except requests.Timeout:
            logging.warning("Тайм-аут для %s", ip)
        except requests.RequestException as error:
            logging.warning("Ошибка API для %s: %s", ip, type(error).__name__)
        except (ValueError, KeyError, TypeError):
            logging.warning("Некорректный ответ для %s", ip)
    return stats


def reputation(ips, config, online):
    if online:
        if not config["api_key"]:
            logging.warning("Нет ключа VirusTotal. Используются только логи")
            return {}
        return get_stats(ips, VT_URL, config["api_key"], config["timeout"])
    try:
        with demo_server(config["demo_data"]) as url:
            return get_stats(ips, url, "", config["timeout"])
    except (OSError, ValueError) as error:
        logging.warning("Учебный API недоступен: %s", error)
        return {}


def risk(alerts, hits, thresholds):
    score = min(50, alerts * 5) + min(50, (hits or 0) * 10)
    index = sum(score >= bound for bound in thresholds)
    return score, LEVELS[index], ACTIONS[index]


def analyze(counts, stats, config):
    threats = []
    for ip, count in counts.items():
        hits = stats.get(ip)
        if count < config["min_alerts"] and (hits or 0) < config["min_malicious"]:
            continue
        score, level, action = risk(count, hits, config["levels"])
        threats.append(dict(ip=ip, alerts=int(count), malicious=hits,
                            risk_score=score, risk_level=level, action=action))
    return sorted(threats, key=lambda row: row["risk_score"], reverse=True)


def react(threats):
    for row in threats:
        message = "{risk_level} риск ({risk_score}) | {ip} | {action}".format(**row)
        logging.info(message)
        if row["risk_level"] != LEVELS[0]:
            print(message)


def chart(labels, values, colors, title, caption, path):
    fig, ax = plt.subplots(figsize=(9, 4.5), layout="constrained")
    bars = ax.bar(labels, values, color=colors, width=0.58)
    ax.bar_label(bars, padding=5, fontsize=12)
    ax.set_ylim(0, max([1] + values) * 1.25)
    ax.set_yticks([])
    ax.spines[:].set_visible(False)
    ax.tick_params(length=0, pad=8)
    ax.set_title(title, loc="left", fontsize=17, weight="bold", color="#16324A")
    ax.set_xlabel(caption, labelpad=16, color="#475D70")
    if not any(values):
        ax.text(0.5, 0.5, "Нет данных для отображения", ha="center",
                transform=ax.transAxes)
    fig.savefig(path, dpi=160)
    plt.close(fig)


def run(config, online):
    out = Path(config["output"])
    out.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(out / "monitor.log", encoding="utf8"),
                                  logging.StreamHandler()])
    logging.getLogger().handlers[-1].setLevel(logging.WARNING)
    mode = "VirusTotal" if online else "Демо"
    logging.info("Начало анализа: %s", mode)
    addresses, status = read_alerts(config["log"])
    counts = pd.Series(addresses, dtype="object").value_counts().to_dict()
    if not counts:
        logging.warning("Нет срабатываний. Проверяю резервный список")
        for value in config["fallback_ips"]:
            try:
                counts[str(ip_address(str(value)))] = 0
            except ValueError:
                logging.warning("Неверный резервный адрес")
    stats = reputation(list(counts), config, online)
    threats = analyze(counts, stats, config)
    react(threats)
    report = dict(mode=mode, log_status=status, total_alerts=len(addresses),
                  ips=len(counts), api_responses=len(stats),
                  unchecked_ips=sorted(set(counts) - set(stats)),
                  threat_count=len(threats), threats=threats)
    with (out / "report.json").open("w", encoding="utf8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
    top = sorted((ip for ip in counts if counts[ip]), key=counts.get, reverse=True)[:5]
    chart(top, [counts[ip] for ip in top], "#217D83", "Топ-5 IP по числу срабатываний",
          mode + "  /  События Suricata типа alert", out / "top_ips.png")
    levels = [sum(t["risk_level"] == name for t in threats) for name in LEVELS]
    chart(LEVELS, levels, COLORS, "Распределение угроз по уровню риска",
          f"{mode}  /  Число уникальных IP с признаками угрозы", out / "risk.png")
    summary = f"{mode} | Ответов API: {len(stats)}/{len(counts)} | Угроз: {len(threats)} | {out}"
    logging.info(summary)
    print(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Путь к JSON с настройками")
    parser.add_argument("--log", help="Файл EVE JSON")
    parser.add_argument("--output", help="Каталог результатов")
    parser.add_argument("--min-alerts", type=int, help="Порог срабатываний")
    parser.add_argument("--online", action="store_true", help="Запросить VirusTotal")
    args = parser.parse_args()
    path = args.config or Path("config.json")
    if not args.config and not path.exists():
        path = Path("config.example.json")
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
        for name in ("log", "output", "min_alerts"):
            if getattr(args, name) is not None:
                config[name] = getattr(args, name)
        for name in ("min_alerts", "min_malicious", "timeout"):
            if type(config[name]) is not int or config[name] < 1:
                raise ValueError(name)
        a, b, c = config["levels"]
        if not 0 < a < b < c <= 100:
            raise ValueError("levels")
        if args.online:
            config["api_key"] = os.environ.get("VT_API_KEY") or config["api_key"]
        run(config, args.online)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(f"Проверьте настройки и пути: {error}")


if __name__ == "__main__":
    main()

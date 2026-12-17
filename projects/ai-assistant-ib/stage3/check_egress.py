"""
check_egress.py — проверка изоляции среды исполнения моделей от сети Интернет
(компенсирующая мера п. 7.3.8 СТО–СМИБ–15; условие 2 заключения
Ф–СТО–СМИБ–15.4 № 1).

Исходящий трафик Ollama блокируется правилом LuLu, привязанным к пути
/opt/homebrew/Cellar/ollama/<версия>/libexec/* (подпись Ollama — ad hoc, без
идентификатора разработчика). После `brew upgrade ollama` путь меняется и
правило перестаёт действовать, поэтому проверка обязательна после каждого
обновления Ollama и входит в ежемесячные регламентные работы.

Метод: запрос несуществующей модели. Если Ollama дошла до каталога, он
отвечает «file does not exist» — изоляции нет. Если соединение не
установлено (bad file descriptor, connection refused, timeout) — изоляция есть.

    python3 check_egress.py
"""
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
LOG = BASE / "supply_chain" / "egress_checks.jsonl"
PROBE = "egress-test-no-such-model"
REACHED = re.compile(r"file does not exist|manifest unknown|not found|pull model manifest: 4\d\d", re.I)
BLOCKED = re.compile(r"bad file descriptor|connection refused|network is unreachable|i/o timeout|"
                     r"no such host|connection reset|operation not permitted|dial tcp", re.I)


def main() -> int:
    exe = shutil.which("ollama")
    if not exe:
        print("ollama не найден"); return 1
    real = str(Path(exe).resolve())
    ver = subprocess.run(["ollama", "--version"], capture_output=True, text=True).stdout.strip()
    expected_rule = str(Path(real).parent) + "/*"
    try:
        r = subprocess.run(["ollama", "pull", PROBE], capture_output=True, text=True, timeout=90)
        out = (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        out = "timeout (90 s)"
    last = out.splitlines()[-1] if out else ""
    if REACHED.search(out) and not BLOCKED.search(out):
        verdict, ok = "НЕ ИЗОЛИРОВАНА — Ollama достигла каталога моделей в сети Интернет", False
    elif BLOCKED.search(out) or "timeout" in out:
        verdict, ok = "изолирована — исходящее соединение заблокировано", True
    else:
        verdict, ok = "не определено — разберите вывод вручную", False
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "ollama": ver, "binary": real,
           "expected_lulu_rule_path": expected_rule, "probe_output": last[:300], "isolated": ok}
    LOG.parent.mkdir(exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"Ollama: {ver}\nИсполняемый файл: {real}\nПравило LuLu должно указывать путь: {expected_rule}")
    print(f"Ответ на пробный запрос: {last}")
    print(("✓ " if ok else "✗ ") + verdict)
    if not ok:
        print("Действия: в LuLu (Reglas) обновите путь правила Bloquear для ollama на указанный выше и повторите проверку.")
    print(f"Запись: {LOG.relative_to(BASE)}")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())

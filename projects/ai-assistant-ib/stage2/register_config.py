"""
register_config.py — осознанная фиксация эталона конфигурации системы ИИ
(системные инструкции и файлы, определяющие меры защиты) — пп. 7.5.6,
7.1.6 СТО–СМИБ–15.

Это и есть шаг «управления изменениями»: после любого изменения кода,
системных инструкций или настроек приложение перестанет отвечать, пока
администратор не подтвердит изменение этой командой с указанием причины.
Каждая регистрация пишется в журнал событий (config_registered) и в
историю реестра (model_registry.json → config_history).

Использование:
    python3 register_config.py --reason "Этап 8: адрес Streamlit, журнал запросов"
    python3 register_config.py --check      # только проверить, без регистрации
"""
import argparse
import getpass
import sys

import integrity
import quota
from query import SYSTEM_PROMPT


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reason", help="причина изменения (обязательна для регистрации)")
    ap.add_argument("--check", action="store_true", help="только сверить с эталоном")
    args = ap.parse_args()

    res = integrity.check_config(SYSTEM_PROMPT)
    if args.check or not args.reason:
        if res["status"] == "verified":
            print(f"✅ конфигурация совпадает с эталоном от {res['registered_at']} ({res['reason']})")
        elif res["status"] == "not_registered":
            print("⚪ эталон конфигурации не зарегистрирован")
        else:
            print("🚫 отличия от эталона: " + ", ".join(res["changed"]))
        if not args.check:
            print('\nДля регистрации укажите причину: python3 register_config.py --reason "..."')
        return 0 if res["ok"] else 1

    if res["ok"]:
        print("Конфигурация не менялась — регистрация не требуется.")
        return 0
    if res["changed"]:
        print("Будут зафиксированы изменения: " + ", ".join(res["changed"]))
    who = getpass.getuser()
    out = integrity.register_config(SYSTEM_PROMPT, args.reason, who)
    quota.log_event("config_registered", who, reason=args.reason,
                    changed=out["changed"] or ["первичная регистрация"])
    print(f"✓ эталон конфигурации зарегистрирован ({who}): {args.reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""
register_models.py — разовая, осознанная регистрация текущих digest'ов
моделей Ollama как доверенного базового состояния (пп. 7.1.8, 7.7.3
СТО–СМИБ–15).

Запускать вручную ПОСЛЕ проверки источника модели (ollama pull из
официального реестра library.ollama.com), и не трогать результат
руками. Повторный запуск без --force не перезаписывает уже
зарегистрированные модели — только сообщает о расхождении, если оно
есть, и добавляет новые модели из списка аргументов.

Использование:
    python3 register_models.py                  # qwen3:8b и bge-m3 (по умолчанию)
    python3 register_models.py qwen3:8b другая-модель
    python3 register_models.py --force qwen3:8b  # осознанно перерегистрировать
"""
import argparse
import json
import sys
import time

from integrity import REGISTRY_PATH, load_registry, ollama_tags


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    import query as q  # модели берутся из настроек системы, а не из жёсткого списка
    parser.add_argument("models", nargs="*", default=[q.CHAT_MODEL, q.EMBED_MODEL],
                         help="Имена моделей для регистрации (по умолчанию: qwen3:8b, bge-m3)")
    parser.add_argument("--force", action="store_true",
                         help="Перезаписать уже зарегистрированный digest (используйте осознанно)")
    args = parser.parse_args()

    try:
        tags = ollama_tags()
    except Exception as e:
        print(f"Не удалось получить список моделей из Ollama ({e}). "
              f"Убедитесь, что Ollama запущен (ollama serve), и повторите.")
        return 1

    registry = load_registry()
    registry.setdefault("models", {})

    changed = False
    for name in args.models:
        digest = tags.get(name)
        if digest is None:
            print(f"⚠ Модель «{name}» не найдена в Ollama (ollama pull {name}?) — пропущена")
            continue
        existing = registry["models"].get(name)
        if existing and not args.force:
            if existing.get("expected_digest") == digest:
                print(f"=  «{name}»: уже зарегистрирована, digest совпадает")
            else:
                print(f"⚠ «{name}»: в реестре зафиксирован другой digest "
                      f"({existing.get('expected_digest')}), текущий — {digest}. "
                      f"Если это осознанное обновление модели — запустите "
                      f"с флагом --force после проверки источника.")
            continue
        registry["models"][name] = {
            "expected_digest": digest,
            "registered_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "source": "ollama library (локальный pull)",
        }
        print(f"✓  «{name}» зарегистрирована: {digest}")
        changed = True

    if changed:
        with open(REGISTRY_PATH, "w", encoding="utf-8") as f:
            json.dump(registry, f, ensure_ascii=False, indent=2)
        print(f"\nРеестр обновлён: {REGISTRY_PATH}")
    else:
        print("\nИзменений не внесено.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

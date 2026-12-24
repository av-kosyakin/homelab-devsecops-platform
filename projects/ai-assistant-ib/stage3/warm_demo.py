"""
warm_demo.py — подготовка живых вопросов перед показом (stage3).

Прогон 24.12.2026 показал: если вопрос уже задавали, Ollama берет прочитанные фрагменты из памяти, чтение занимает
0 с вместо 40–60 с. Скрипт заранее «прочитывает» фрагменты живых вопросов тем же конвейером, что и веб-интерфейс.
Ответы при этом НЕ готовятся и не сохраняются: на показе модель пишет их заново. Об этой подготовке нужно сказать вслух.

Модель остается загруженной 3 часа (обычно Ollama выгружает ее через 5 минут простоя, и подготовка теряется).
Память ограничена: удерживаются несколько последних вопросов, поэтому второй проход проверяет, какие из них готовы.

    python3 warm_demo.py            # подготовить и проверить
    python3 warm_demo.py --check    # только проверить
"""
import sys
import time

import requests

import content_filter as cf
import kb_store
import query as q

LIVE = [
    "на какой срок выдают постоянный пропуск работнику метрополитена?",
    "Как должны быть защищены базы данных пропусков на объекты метрополитена?",
    "Кого обязан назначить субъект транспортной инфраструктуры в целях обеспечения транспортной безопасности метрополитена?",
    "Сколько категорий значимости установлено для объектов КИИ?",
    "Как ГОСТ Р 50922-2006 определяет защиту информации?",
]
KEEP = "3h"


def read(client, question: str) -> dict:
    """Поиск и чтение фрагментов моделью; генерируется один токен, ответ отбрасывается."""
    v = cf.check_input(question)
    results, _ = cf.screen_results(q.retrieve(client, v.text))
    return q.call_chat_with_metrics(q.build_context(results), v.text)[1]


def main() -> int:
    client = kb_store.get_client()
    kb_store.require_server(client)
    q.CHAT_MAX_TOKENS = 1
    post = requests.post

    def post_keep(url, json=None, **kw):              # тот же запрос, что у интерфейса, плюс срок хранения модели в памяти
        return post(url, json=dict(json or {}, keep_alive=KEEP), **kw)

    requests.post = post_keep
    if "--check" not in sys.argv:
        print("Подготовка (чтение фрагментов):")
        for x in LIVE:
            m = read(client, x)
            print(f"  {m['prompt_ms'] / 1000:5.0f} с  {m['prompt_tokens']:6d} токенов  {x}", flush=True)
    print("Проверка:")
    ready = 0
    for x in LIVE:
        t0 = time.time()
        m = read(client, x)
        ok = m["prompt_ms"] < 5000
        ready += ok
        print(f"  {'ГОТОВ   ' if ok else 'НЕ ГОТОВ'}  до начала ответа {time.time() - t0:4.0f} с   {x}", flush=True)
    for m in requests.get(f"{q.OLLAMA_URL}/api/ps", timeout=10).json().get("models", []):
        print(f"В памяти: {m['name']}, до {str(m.get('expires_at', ''))[11:16]}")
    print(f"Готово к показу: {ready} из {len(LIVE)}")
    return 0 if ready == len(LIVE) else 1


if __name__ == "__main__":
    sys.exit(main())

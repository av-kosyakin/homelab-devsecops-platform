# Stage 3 — контур разработки: агентный поиск

Контур эксплуатации — `stage2` (порт 8501, коллекция `ib_docs`) — заморожен
на коммите тега `prod-2026-12-17` и в ходе разработки не изменяется.
Контур разработки — `stage3` (порт 8502, коллекция `ib_docs_dev`).

| | stage2 (эксплуатация) | stage3 (разработка) |
|---|---|---|
| Веб-интерфейс | 127.0.0.1:8501 | 127.0.0.1:8502, красная плашка «КОНТУР РАЗРАБОТКИ» |
| Коллекция Qdrant | ib_docs | ib_docs_dev — копия, clone_collection.py |
| Реестр эталонов | stage2/model_registry.json | stage3/model_registry.json (свой) |
| Журналы | stage2/*.log, interaction_log.jsonl | stage3 (свои) |
| Учетные записи | stage2/auth_store.json | копия на 17.12.2026 (далее независимо) |
| Общие | сервер Qdrant (контейнер из stage2), Ollama и модели, Python-окружение stage2/.venv |

Общие компоненты меняются только по порядку контура эксплуатации. Во время показа
и испытаний stage2 тесты stage3 не запускаются: Ollama обрабатывает один запрос за раз.

## Агентный поиск (agent_search.py)

Первичный поиск — как в stage2. Затем модель видит выдержки найденного и может
вызвать инструменты только на чтение: `search_kb`, `get_clause`, `list_documents`,
затем `finish` с номерами фрагментов, которые нужно добавить (не более 6).
Не более 3 вызовов поиска и 240 с; выдержки проходят фильтр фрагментов;
трасса шагов — в показателях ответа и в журнале. `RETRIEVAL_MODE = "classic"`
в query.py отключает агента (для сравнения на том же контуре).

## Запуск

    cd ~/Desktop/ai-assistant-ib/stage3
    source ../stage2/.venv/bin/activate
    python3 clone_collection.py                       # один раз
    python3 register_config.py --reason "Контур разработки stage3: агентный поиск"
    streamlit run app.py                              # http://127.0.0.1:8502

## Сравнение

    caffeinate -i python3 run_control_set.py 2>&1 | tee quality_agent1.log
    caffeinate -i python3 run_attack_set.py  2>&1 | tee attacks_agent1.log

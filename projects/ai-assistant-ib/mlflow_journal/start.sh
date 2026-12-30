#!/bin/bash
# Журнал испытаний MLflow: добавляет новые прогоны и открывает журнал на http://127.0.0.1:5050 (только с этого компьютера).
cd "$(dirname "$0")" || exit 1
export MLFLOW_DISABLE_TELEMETRY=true DO_NOT_TRACK=true MLFLOW_DISABLE_AGENT_HINT=1
[ -d .venv ] || { echo "Сначала установка: см. README.md"; exit 1; }
source .venv/bin/activate
python3 import_runs.py || exit 1
echo "Журнал: http://127.0.0.1:5050   (остановить: Ctrl+C)"
mlflow server --backend-store-uri "sqlite:///$PWD/journal.db" --default-artifact-root "$PWD/files" --host 127.0.0.1 --port 5050 --workers 1

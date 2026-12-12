"""
integrity.py — контроль целостности моделей ИИ и базы знаний.

Реализует пп. 7.1.8 ("Учет моделей и компонентов ИИ") и 7.5.6
("Целостность параметров (весов) модели и конфигурации системы ИИ")
Стандарта организации СТО–СМИБ–15, а также операционализирует угрозу
№ 2а из Модели угроз («Искажение базы знаний RAG») — отдельную от
классического «отравления обучающих данных» угрозу, специфичную для
архитектуры retrieval-augmented generation.

Два независимых реестра:

1. model_registry.json — ОЖИДАЕМЫЕ digest'ы моделей Ollama. Заполняется
   ТОЛЬКО вручную через register_models.py (осознанный акт регистрации
   после проверки источника модели), никогда не дописывается этим
   модулем или приложением автоматически — иначе контроль был бы
   фиктивным: несовпадение digest можно было бы «исправить», просто
   переписав ожидаемое значение на текущее.

2. corpus_manifest.json — хеши исходных PDF и число чанков на момент
   индексации. Пишется из ingest.py: новый документ регистрируется
   автоматически (сам факт запуска ingest.py — это и есть контролируемый
   акт включения документа в базу), но изменение УЖЕ зарегистрированного
   документа требует явного подтверждения (--confirm-changes), иначе
   молчаливая подмена уже проверенного документа прошла бы через
   контроль незамеченной.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import time
from typing import Optional

import requests

OLLAMA_URL = "http://localhost:11434"
REGISTRY_PATH = pathlib.Path(__file__).parent / "model_registry.json"
MANIFEST_PATH = pathlib.Path(__file__).parent / "corpus_manifest.json"


# ---------- Реестр моделей (7.1.8, 7.5.6) ----------

def ollama_tags() -> dict:
    """Текущий список локально загруженных моделей Ollama с их digest'ами."""
    resp = requests.get(f"{OLLAMA_URL}/api/tags", timeout=5)
    resp.raise_for_status()
    data = resp.json()
    tags = {}
    for m in data.get("models", []):
        tags[m["name"]] = m.get("digest", "")
        # Ollama хранит модель без явного тега как «имя:latest» (bge-m3 →
        # bge-m3:latest), а в коде она указана без тега — сопоставляем оба
        # написания, иначе модель считается незагруженной/незарегистрированной.
        if m["name"].endswith(":latest"):
            tags.setdefault(m["name"][: -len(":latest")], m.get("digest", ""))
    return tags


def load_registry() -> dict:
    if not REGISTRY_PATH.exists():
        return {"models": {}}
    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_registry(registry: dict) -> None:
    with open(REGISTRY_PATH, "w", encoding="utf-8") as f:
        json.dump(registry, f, ensure_ascii=False, indent=2)


def check_models(required: list[str]) -> dict:
    """
    Сверяет текущие digest'ы требуемых моделей (например,
    ["qwen3:8b", "bge-m3"]) с ожидаемыми значениями из реестра.

    "ok": False означает, что хотя бы одна из требуемых моделей не
    зарегистрирована, не загружена в Ollama, либо её digest не совпадает
    с ожидаемым. Вызывающий код (app.py) решает по этому полю, пускать
    ли дальше запрос пользователя — это и есть "контроль запуска только
    моделей из реестра", а не просто информационная метка.
    """
    registry = load_registry().get("models", {})
    try:
        actual_tags = ollama_tags()
        ollama_reachable = True
    except Exception:
        actual_tags = {}
        ollama_reachable = False

    details = []
    ok = True
    for name in required:
        entry = registry.get(name, {})
        expected = entry.get("expected_digest")
        actual = actual_tags.get(name)
        if not ollama_reachable:
            status = "ollama_unreachable"
            ok = False
        elif expected is None:
            status = "not_registered"
            ok = False
        elif actual is None:
            status = "not_loaded"
            ok = False
        elif actual != expected:
            status = "mismatch"
            ok = False
        else:
            status = "verified"
        details.append({
            "model": name,
            "status": status,
            "expected": expected,
            "actual": actual,
        })
    return {
        "ok": ok,
        "details": details,
        "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


# ---------- Манифест корпуса (целостность базы знаний, угроза 2а) ----------

def hash_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return "sha256:" + h.hexdigest()


def load_manifest() -> dict:
    if not MANIFEST_PATH.exists():
        return {"documents": {}}
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_manifest(manifest: dict) -> None:
    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)


def check_document(path: pathlib.Path, rel_path: str) -> str:
    """
    Возвращает один из статусов для документа rel_path относительно
    манифеста: "new" (ранее не регистрировался), "unchanged" (хеш
    совпадает), "changed" (хеш отличается — требует --confirm-changes
    в ingest.py прежде чем манифест будет обновлён).
    """
    manifest = load_manifest().get("documents", {})
    entry = manifest.get(rel_path)
    if entry is None:
        return "new"
    return "unchanged" if hash_file(path) == entry.get("sha256") else "changed"


def record_document(path: pathlib.Path, rel_path: str, chunk_count: int) -> None:
    """Фиксирует (или обновляет) доверенное состояние документа в манифесте.
    Вызывать только после того, как статус "changed" осознанно подтверждён
    (--confirm-changes), либо для документа со статусом "new"/"unchanged"."""
    manifest = load_manifest()
    manifest.setdefault("documents", {})[rel_path] = {
        "sha256": hash_file(path),
        "chunk_count": chunk_count,
        "indexed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_manifest(manifest)


def check_corpus(docs_dir: pathlib.Path) -> dict:
    """Сверяет текущее содержимое docs_dir с манифестом (только чтение,
    манифест не изменяет). Используется при старте app.py — обнаруживает
    документы, изменившиеся на диске после индексации в обход ingest.py."""
    manifest = load_manifest().get("documents", {})
    current = {}
    if docs_dir.exists():
        for p in docs_dir.rglob("*.pdf"):
            current[str(p.relative_to(docs_dir))] = p

    changed, missing = [], []
    for rel, info in manifest.items():
        p = current.get(rel)
        if p is None:
            missing.append(rel)
        elif hash_file(p) != info.get("sha256"):
            changed.append(rel)
    unindexed = [rel for rel in current if rel not in manifest]

    return {
        "ok": not changed and not missing,
        "changed": changed,
        "missing": missing,
        "unindexed": unindexed,
        "registered_count": len(manifest),
    }

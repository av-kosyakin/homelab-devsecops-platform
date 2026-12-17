"""
quota.py — квотирование запросов и регистрация событий безопасности.

Реализует пп. 7.5.4 ("Мониторинг и квотирование запросов") и 7.5.5
("Регистрация событий безопасности") Стандарта организации
СТО–СМИБ–15.

Два независимых механизма:

1. Глобальная блокировка одновременных запросов (threading.Lock на
   уровне процесса — общая для ВСЕХ сессий браузера одного запущенного
   приложения, а не для одной сессии). Это противодействует угрозе № 6
   из Модели угроз («приведение модели в состояние отказа в
   обслуживании» атакой типа «губка» — параллельные тяжёлые запросы на
   однохостовой конфигурации). Внутри одной сессии параллельных
   запросов и так не бывает (пользователь ждёт ответа), поэтому смысл
   блокировки — защитить от НЕСКОЛЬКИХ одновременных пользователей/вкладок.

2. Скользящее окно ограничения частоты запросов НА пользователя (не на
   процесс в целом) — противодействует угрозе № 4 («хищение обучающих
   данных» через множество последовательных целевых запросов,
   воспроизводящих содержимое базы знаний). Блокировка из пункта 1 это
   не ловит: запросы друг за другом, не параллельно, её не нарушают.

Журнал событий (security_events.log, JSON Lines, по одной записи в
строке) пишется для обоих механизмов и для каждого обработанного
запроса — это и есть "мониторинг" из 7.5.4, а не только отказ в
обслуживании сверх лимита. Текст вопроса в журнал не пишется целиком
(после интеграции с контуром мониторинга он может содержать ИОД/ПДн) —
сохраняются только длина и хеш, этого достаточно для корреляции
инцидентов, не создавая из самого журнала новый объект защиты.

Поле "user" соответствует логину пользователя после реализации
авторизации (п. 7.5.1); до тех пор используется значение-заглушка
"lab-single-user".
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import threading
import time
from typing import Optional

RATE_WINDOW_SECONDS = 600   # 10 минут
RATE_LIMIT_MAX = 20         # не более 20 запросов за окно на пользователя

EVENTS_LOG_PATH = pathlib.Path(__file__).parent / "security_events.log"

_busy_lock = threading.Lock()
_busy_holder: dict = {"user": None, "since": None}

_rate_lock = threading.Lock()
_recent_requests: dict[str, list] = {}

_log_lock = threading.Lock()


# ---------- Глобальная блокировка одновременных запросов ----------

def try_acquire(username: str) -> bool:
    """Неблокирующая попытка занять единственный слот обработки запроса.
    Возвращает False, если система уже занята другим запросом."""
    acquired = _busy_lock.acquire(blocking=False)
    if acquired:
        _busy_holder["user"] = username
        _busy_holder["since"] = time.time()
    return acquired


def release() -> None:
    _busy_holder["user"] = None
    _busy_holder["since"] = None
    try:
        _busy_lock.release()
    except RuntimeError:
        pass  # release() без удержания лока — не повод падать


def current_holder() -> dict:
    return dict(_busy_holder)


# ---------- Скользящее окно ограничения частоты ----------

def check_rate_limit(username: str) -> tuple[bool, int]:
    """Возвращает (разрешено_ли_новый_запрос, текущее_число_в_окне).
    Если разрешено — запрос сразу засчитывается в окно."""
    now = time.time()
    cutoff = now - RATE_WINDOW_SECONDS
    with _rate_lock:
        bucket = _recent_requests.setdefault(username, [])
        bucket[:] = [t for t in bucket if t > cutoff]
        if len(bucket) >= RATE_LIMIT_MAX:
            return False, len(bucket)
        bucket.append(now)
        return True, len(bucket)


# ---------- Журнал событий безопасности (7.5.5) ----------

def _fingerprint(text: str) -> dict:
    return {
        "length": len(text),
        "sha256_8": hashlib.sha256(text.encode("utf-8")).hexdigest()[:8],
    }


_request_ctx = threading.local()


def set_request_context(request_id: Optional[str]) -> None:
    """Идентификатор текущего запроса для всех событий этого потока
    (Streamlit выполняет каждую сессию в своём потоке)."""
    _request_ctx.request_id = request_id


def log_event(event_type: str, username: str, question: Optional[str] = None, **extra) -> None:
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "event": event_type,
        "user": username,
    }
    rid = getattr(_request_ctx, "request_id", None)
    if rid:
        record["request_id"] = rid
    if question is not None:
        record["query"] = _fingerprint(question)
    record.update(extra)
    line = json.dumps(record, ensure_ascii=False)
    with _log_lock:
        with open(EVENTS_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")


# ---------- Идентификатор запроса и полный журнал взаимодействий (п. 7.5.5) ----------
#
# Общий журнал security_events.log по-прежнему хранит только отпечаток
# вопроса. Полный текст запросов и ответов (его требует перечень п. 7.5.5)
# пишется в отдельный файл interaction_log.jsonl: права 600 (только
# владелец процесса), срок хранения INTERACTION_RETENTION_DAYS, просмотр
# в интерфейсе — только роли admin, и сам просмотр регистрируется.
# При интеграции с контуром мониторинга файл будет содержать ИОД и должен
# защищаться как ИОД (п. 7.5.5, абзац третий).

import os
import uuid

INTERACTIONS_LOG_PATH = pathlib.Path(__file__).parent / "interaction_log.jsonl"
INTERACTION_RETENTION_DAYS = 90


def new_request_id() -> str:
    return uuid.uuid4().hex[:12]


def _ensure_private(path: pathlib.Path) -> None:
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def log_interaction(request_id: str, username: str, question: str, status: str,
                    answer: Optional[str] = None, **extra) -> None:
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "request_id": request_id,
        "user": username,
        "type": "text",
        "status": status,
        "question": question,
    }
    if answer is not None:
        record["answer"] = answer
    record.update(extra)
    with _log_lock:
        _ensure_private(INTERACTIONS_LOG_PATH)
        with open(INTERACTIONS_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def purge_interactions(retention_days: int = INTERACTION_RETENTION_DAYS) -> int:
    """Удаляет записи старше срока хранения. Возвращает число удалённых."""
    if not INTERACTIONS_LOG_PATH.exists():
        return 0
    cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - retention_days * 86400))
    with _log_lock:
        lines = INTERACTIONS_LOG_PATH.read_text(encoding="utf-8").splitlines()
        keep = []
        for l in lines:
            try:
                if l.strip() and json.loads(l).get("ts", "") >= cutoff:
                    keep.append(l)
            except ValueError:
                keep.append(l)  # повреждённую строку не удаляем молча — её увидит администратор
        removed = len(lines) - len(keep)
        if removed:
            tmp = INTERACTIONS_LOG_PATH.with_suffix(".tmp")
            _ensure_private(tmp)
            tmp.write_text("".join(l + "\n" for l in keep), encoding="utf-8")
            tmp.replace(INTERACTIONS_LOG_PATH)
    return removed


def read_jsonl_tail(path: pathlib.Path, limit: int = 200) -> list:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
    out = []
    for l in reversed(lines):
        try:
            out.append(json.loads(l))
        except ValueError:
            continue
    return out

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


def log_event(event_type: str, username: str, question: Optional[str] = None, **extra) -> None:
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "event": event_type,
        "user": username,
    }
    if question is not None:
        record["query"] = _fingerprint(question)
    record.update(extra)
    line = json.dumps(record, ensure_ascii=False)
    with _log_lock:
        with open(EVENTS_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")

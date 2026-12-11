"""
auth.py — многопользовательская авторизация: пароль + TOTP (2FA).

Реализует п. 7.5.1 ("Идентификация, аутентификация и управление
доступом") СТО–СМИБ–15 применительно к веб-интерфейсу (app.py) — это
реальная точка входа пользователей в продакшне; query.py (локальный
CLI-инструмент разработчика, без сетевой экспозиции) этим экраном
сознательно не накрыт — см. Этап 7 README.

Хранилище учётных записей (auth_store.json) — с самого начала
многопользовательское: логин → хеш пароля (bcrypt) + TOTP-секрет + роль
+ состояние (активна/заблокирована, счётчик неудачных попыток), а не
один общий пароль на всех. Так квотирование и журнал событий (quota.py)
опираются на настоящий логин, и в журнале видно, КТО сделал запрос.

Учётные записи создаются ТОЛЬКО администратором из локальной консоли
(manage_users.py), а не из веб-формы. Причина: когда интерфейс
опубликован в сети, форма «создать первого администратора» на пустой
системе позволила бы первому, кто откроет страницу, стать
администратором. Веб-интерфейс только проверяет учётные данные.

Меры против подбора и повторного использования:
  * блокировка учётной записи после MAX_FAILED_ATTEMPTS неудачных
    попыток подряд на LOCKOUT_SECONDS (состояние хранится в
    auth_store.json и переживает перезапуск);
  * TOTP-код одноразовый: код того же или более раннего 30-секундного
    шага повторно не принимается (защита от перехвата и повтора);
  * для несуществующего логина всё равно выполняется проверка bcrypt —
    время ответа не выдаёт, существует ли логин;
  * сессия завершается после SESSION_IDLE_SECONDS бездействия.
Все входы, отказы, блокировки и выходы пишутся в security_events.log
(п. 7.5.5) — без паролей и кодов.

auth_store.json содержит секреты (хеш пароля, TOTP-секрет) и НЕ должен
попадать в git — исключение добавлено в .gitignore обоих зеркал заранее.

Требования к паролю (заданы пользователем проекта): не короче 8
символов, строчные и заглавные буквы, цифры и символы.
"""
from __future__ import annotations

import hmac
import json
import pathlib
import re
import threading
import time
from typing import Optional

import bcrypt
import pyotp

import quota

STORE_PATH = pathlib.Path(__file__).parent / "auth_store.json"

PASSWORD_MIN_LENGTH = 8
_HAS_LOWER = re.compile(r"[a-zа-яё]")
_HAS_UPPER = re.compile(r"[A-ZА-ЯЁ]")
_HAS_DIGIT = re.compile(r"[0-9]")
# Символ — всё, что не буква, не цифра и не пробел (подчёркивание тоже символ).
_HAS_SYMBOL = re.compile(r"[^A-Za-zА-Яа-яЁё0-9\s]")
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.\-]{3,32}$")

ROLES = ("admin", "analyst")
ISSUER = "ИИ-помощник по документам ИБ"

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60
SESSION_IDLE_SECONDS = 30 * 60
TOTP_STEP = 30

# Хеш-заглушка для несуществующих логинов (выравнивание времени ответа).
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt())

_store_lock = threading.Lock()


# ---------- Хранилище ----------

def _load_store() -> dict:
    if not STORE_PATH.exists():
        return {"users": {}}
    with open(STORE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_store(store: dict) -> None:
    tmp = STORE_PATH.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(store, f, ensure_ascii=False, indent=2)
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    tmp.replace(STORE_PATH)  # атомарная замена — файл не окажется недописанным


def has_users() -> bool:
    return bool(_load_store().get("users"))


def list_users() -> list[dict]:
    store = _load_store()
    out = []
    for name, u in sorted(store.get("users", {}).items()):
        out.append({
            "username": name,
            "role": u.get("role", "analyst"),
            "active": u.get("active", True),
            "locked": u.get("locked_until", 0) > time.time(),
            "failed_attempts": u.get("failed_attempts", 0),
            "created_at": u.get("created_at", ""),
        })
    return out


# ---------- Проверка требований к паролю ----------

def validate_password_strength(password: str) -> Optional[str]:
    """None — пароль годится; иначе текст причины отказа."""
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"пароль должен быть не короче {PASSWORD_MIN_LENGTH} символов"
    if not (_HAS_LOWER.search(password) and _HAS_UPPER.search(password)
            and _HAS_DIGIT.search(password) and _HAS_SYMBOL.search(password)):
        return "пароль должен содержать строчные и заглавные буквы, цифру и символ"
    return None


def _hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


# ---------- Управление пользователями (вызывается из manage_users.py) ----------

def create_user(username: str, password: str, role: str = "analyst"):
    """Возвращает (успех, сообщение, totp_secret|None). Секрет отдаётся
    только в момент создания, чтобы администратор передал его владельцу."""
    if not _USERNAME_RE.match(username or ""):
        return False, "логин: 3-32 символа, латиница/цифры/._-", None
    if role not in ROLES:
        return False, f"роль должна быть одной из: {', '.join(ROLES)}", None
    reason = validate_password_strength(password)
    if reason:
        return False, reason, None

    with _store_lock:
        store = _load_store()
        store.setdefault("users", {})
        if username in store["users"]:
            return False, "пользователь с таким логином уже существует", None
        secret = pyotp.random_base32()
        store["users"][username] = {
            "password_hash": _hash_password(password),
            "totp_secret": secret,
            "role": role,
            "active": True,
            "failed_attempts": 0,
            "locked_until": 0,
            "last_totp_step": 0,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        _save_store(store)
    quota.log_event("user_created", "admin-console", target=username, role=role)
    return True, "учётная запись создана", secret


def _update_user(username: str, event: str, **fields):
    with _store_lock:
        store = _load_store()
        user = store.get("users", {}).get(username)
        if user is None:
            return False, "пользователь не найден"
        user.update(fields)
        _save_store(store)
    quota.log_event(event, "admin-console", target=username)
    return True, "ok"


def set_active(username: str, active: bool):
    return _update_user(username, "user_enabled" if active else "user_disabled", active=active)


def unlock_user(username: str):
    return _update_user(username, "user_unlocked", failed_attempts=0, locked_until=0)


def set_password(username: str, password: str):
    reason = validate_password_strength(password)
    if reason:
        return False, reason
    return _update_user(username, "password_changed", password_hash=_hash_password(password),
                        failed_attempts=0, locked_until=0)


def reset_totp(username: str):
    """Новый TOTP-секрет (например, потерян телефон). Возвращает (ok, msg, secret)."""
    secret = pyotp.random_base32()
    ok, msg = _update_user(username, "totp_reset", totp_secret=secret, last_totp_step=0)
    return ok, msg, (secret if ok else None)


def get_role(username: str) -> str:
    return _load_store().get("users", {}).get(username, {}).get("role", "analyst")


def provisioning_uri(username: str, secret: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


# ---------- Проверка учётных данных ----------

def _match_totp_step(secret: str, code: str, now: float) -> Optional[int]:
    """Номер 30-секундного шага, которому соответствует код (с допуском ±1
    шаг на расхождение часов), или None."""
    code = (code or "").strip()
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret)
    current = int(now) // TOTP_STEP
    for step in (current - 1, current, current + 1):
        if hmac.compare_digest(totp.at(step * TOTP_STEP), code):
            return step
    return None


def verify_credentials(username: str, password: str, totp_code: str, now: Optional[float] = None):
    """Возвращает (успех, сообщение). При неверном логине или пароле
    сообщение одинаковое — чтобы не подтверждать существование логина."""
    now = time.time() if now is None else now
    generic = "неверный логин, пароль или код"

    with _store_lock:
        store = _load_store()
        user = store.get("users", {}).get(username or "")

        if user is None:
            bcrypt.checkpw((password or "").encode("utf-8"), _DUMMY_HASH)  # выравнивание времени
            quota.log_event("login_failed", username or "", reason="unknown_user")
            return False, generic

        if not user.get("active", True):
            quota.log_event("login_failed", username, reason="account_disabled")
            return False, "учётная запись отключена администратором"

        if user.get("locked_until", 0) > now:
            minutes = int((user["locked_until"] - now) // 60) + 1
            quota.log_event("login_failed", username, reason="account_locked")
            return False, f"учётная запись временно заблокирована после неудачных попыток (≈{minutes} мин.)"

        try:
            password_ok = bcrypt.checkpw((password or "").encode("utf-8"),
                                         user["password_hash"].encode("ascii"))
        except ValueError:
            password_ok = False

        step = _match_totp_step(user["totp_secret"], totp_code, now) if password_ok else None
        replay = step is not None and step <= user.get("last_totp_step", 0)

        if not password_ok or step is None or replay:
            user["failed_attempts"] = user.get("failed_attempts", 0) + 1
            reason = "bad_password" if not password_ok else ("totp_replay" if replay else "bad_totp")
            locked_now = user["failed_attempts"] >= MAX_FAILED_ATTEMPTS
            if locked_now:
                user["locked_until"] = now + LOCKOUT_SECONDS
                user["failed_attempts"] = 0
            _save_store(store)
            quota.log_event("login_failed", username, reason=reason)
            if locked_now:
                quota.log_event("account_locked", username, seconds=LOCKOUT_SECONDS)
                return False, f"слишком много неудачных попыток — учётная запись заблокирована на {LOCKOUT_SECONDS // 60} мин."
            if replay:
                return False, "этот код уже использован — дождитесь следующего кода в приложении"
            return False, generic

        user["failed_attempts"] = 0
        user["locked_until"] = 0
        user["last_totp_step"] = step
        user["last_login_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        _save_store(store)

    quota.log_event("login_success", username)
    return True, "ok"


# ---------- Экран входа (Streamlit) ----------

def render_login_gate() -> Optional[str]:
    """Если пользователь аутентифицирован в этой сессии браузера и не
    бездействовал дольше SESSION_IDLE_SECONDS — возвращает логин. Иначе
    рисует форму входа и останавливает выполнение скрипта (st.stop())."""
    import streamlit as st  # импорт здесь: остальные функции модуля работают и без Streamlit

    now = time.time()
    username = st.session_state.get("username")
    if username:
        last = st.session_state.get("_last_activity", now)
        user = _load_store().get("users", {}).get(username)
        if now - last > SESSION_IDLE_SECONDS:
            quota.log_event("session_expired", username)
            logout()
            st.info("Сессия завершена из-за бездействия — войдите снова.")
        elif user is None or not user.get("active", True):
            quota.log_event("session_revoked", username)
            logout()
            st.warning("Учётная запись отключена или удалена — сессия завершена.")
        else:
            st.session_state["_last_activity"] = now
            return username

    st.title("🔒 Вход в ИИ-помощник по документам ИБ")

    if not has_users():
        st.error(
            "Учётных записей ещё нет. Администратор создаёт их из локальной "
            "консоли на сервере:\n\n`python3 manage_users.py add <логин> --role admin`\n\n"
            "Создание учётных записей через веб-форму намеренно не предусмотрено."
        )
        st.stop()

    with st.form("login_form"):
        login = st.text_input("Логин")
        password = st.text_input("Пароль", type="password")
        totp_code = st.text_input("Код из приложения (TOTP)", max_chars=6)
        submitted = st.form_submit_button("Войти")

    if submitted:
        ok, msg = verify_credentials(login.strip(), password, totp_code)
        if ok:
            st.session_state["username"] = login.strip()
            st.session_state["role"] = get_role(login.strip())
            st.session_state["_last_activity"] = time.time()
            st.rerun()
        else:
            st.warning(msg)

    st.stop()
    return None


def logout(explicit: bool = False) -> None:
    import streamlit as st
    username = st.session_state.get("username")
    if explicit and username:
        quota.log_event("logout", username)
    for key in ("username", "role", "_last_activity"):
        st.session_state.pop(key, None)

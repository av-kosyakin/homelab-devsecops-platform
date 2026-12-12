"""
admin_panel.py — панель администратора веб-интерфейса (пп. 7.5.1, 7.5.5, 7.9.1
СТО–СМИБ–15).

Доступна только роли admin (роль читается из auth_store.json на каждом
прогоне, а не из сессии браузера). Аналитик видит только чат и статусы.
Каждый просмотр полного журнала запросов и ответов регистрируется в
журнале событий: доступ к нему ограничен (п. 7.5.5, абзац третий).
"""
from __future__ import annotations

import json

import streamlit as st

import auth
import content_filter as cf
import integrity
import quota


def _table(records: list, columns: list) -> None:
    if not records:
        st.caption("Записей нет.")
        return
    rows = []
    for r in records:
        row = {c: r.get(c, "") for c in columns}
        extra = {k: v for k, v in r.items() if k not in columns}
        row["подробности"] = json.dumps(extra, ensure_ascii=False) if extra else ""
        rows.append(row)
    st.dataframe(rows, use_container_width=True, hide_index=True)


def render(current_user: str, system_prompt: str, models: list) -> None:
    st.title("🔐 Панель администратора")
    st.caption(f"Администратор: `{current_user}`. Аналитикам эта панель недоступна.")

    t_events, t_dialogs, t_users, t_integrity, t_quarantine = st.tabs(
        ["Журнал событий", "Запросы и ответы", "Пользователи", "Целостность", "Карантин"])

    with t_events:
        limit = st.selectbox("Последних событий", [50, 200, 1000], index=1, key="adm_ev_limit")
        events = quota.read_jsonl_tail(quota.EVENTS_LOG_PATH, limit)
        kinds = sorted({e.get("event", "") for e in events})
        chosen = st.multiselect("Типы событий", kinds, key="adm_ev_kinds")
        if chosen:
            events = [e for e in events if e.get("event") in chosen]
        _table(events, ["ts", "event", "user", "request_id"])

    with t_dialogs:
        st.warning("Полный текст запросов и ответов. При интеграции с контуром мониторинга "
                   "здесь будет ИОД — просмотр регистрируется в журнале событий.")
        if st.button("Показать последние 50 записей", key="adm_show_dialogs"):
            quota.log_event("admin_viewed_interactions", current_user)
            st.session_state["adm_dialogs_open"] = True
        if st.session_state.get("adm_dialogs_open"):
            st.caption(f"Срок хранения: {quota.INTERACTION_RETENTION_DAYS} дней; файл "
                       f"{quota.INTERACTIONS_LOG_PATH.name}, права 600.")
            for r in quota.read_jsonl_tail(quota.INTERACTIONS_LOG_PATH, 50):
                title = f"{r.get('ts', '')} · {r.get('user', '')} · {r.get('status', '')} · {r.get('request_id', '')}"
                with st.expander(title):
                    st.markdown(f"**Вопрос:** {r.get('question', '')}")
                    if r.get("answer"):
                        st.markdown("**Ответ:**")
                        st.text(r["answer"])
                    extra = {k: v for k, v in r.items()
                             if k not in ("ts", "user", "status", "request_id", "question", "answer")}
                    if extra:
                        st.json(extra)

    with t_users:
        st.caption("Учётные записи создаются и изменяются только из консоли: "
                   "`python3 manage_users.py …`")
        _table(auth.list_users(), ["username", "role", "active", "locked", "failed_attempts", "created_at"])

    with t_integrity:
        st.markdown("**Модели**")
        st.json(integrity.check_models(models))
        st.markdown("**Конфигурация и системные инструкции**")
        st.json(integrity.check_config(system_prompt))
        hist = integrity.load_registry().get("config_history", [])
        st.markdown("**История регистраций конфигурации (управление изменениями)**")
        _table(list(reversed(hist)), ["registered_at", "registered_by", "reason"])

    with t_quarantine:
        summary = cf.load_quarantine_summary()
        if summary is None:
            st.caption("Проверка базы не выполнялась — `python3 scan_corpus.py`.")
        else:
            st.json(summary)
            try:
                report = json.loads(cf.QUARANTINE_REPORT_PATH.read_text(encoding="utf-8"))
                _table(report.get("quarantined", []), ["source_file", "label", "rules"])
            except (OSError, ValueError):
                pass

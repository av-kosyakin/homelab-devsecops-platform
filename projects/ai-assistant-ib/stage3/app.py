"""
ИИ-помощник по документам ИБ — MVP веб-интерфейс (Streamlit).

Тонкая обёртка над query.py: использует ТЕ ЖЕ функции retrieve/build_context/
call_chat/substitute_citations/find_freeform_references, что и терминальная
версия, — поведение (ретривал, промпт, подстановка меток [N], проверка
самодеятельных ссылок модели) идентично; отличается только отображение.

Запуск (из каталога stage2):
    source .venv/bin/activate
    streamlit run app.py

Важно: Qdrant работает в локальном файловом режиме (без сервера) — базу
данных может держать открытой только ОДИН процесс одновременно. Если
параллельно где-то запущен query.py или другой экземпляр этого приложения,
при старте будет ошибка блокировки (storage is locked) — закройте его и
перезапустите streamlit.

Оформление (цвета, favicon, скрытие панели разработчика) настраивается в
.streamlit/config.toml рядом с этим файлом — он применяется при старте
сервера, так что после правки темы streamlit нужно перезапустить
(остановить Ctrl+C и запустить заново), просто обновлением страницы в
браузере тема не подхватится.
"""

import pathlib
import sys
import time

import requests
import streamlit as st
from qdrant_client import QdrantClient

# Резолвим относительные пути (qdrant_data) от каталога этого файла, а не от
# текущей рабочей директории запуска streamlit — иначе "streamlit run app.py"
# из другого места не найдёт базу знаний.
BASE_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import query as q  # noqa: E402  (путь должен быть добавлен раньше импорта)
import integrity  # noqa: E402
import quota  # noqa: E402
import auth  # noqa: E402
import content_filter as cf  # noqa: E402
import admin_panel  # noqa: E402
import kb_store  # noqa: E402
import acts_tab  # noqa: E402  (вкладка «Акты классификации»)

ASSISTANT_AVATAR = "🛡️"
USER_AVATAR = "🧑‍💻"

EXAMPLE_QUESTIONS = [
    "Что такое объект критической информационной инфраструктуры согласно 187-ФЗ?",
    "Что считается персональными данными согласно 152-ФЗ?",
    "Сколько уровней безопасности объектов транспортной инфраструктуры установлено и какой из них действует постоянно?",
    "Как должны быть защищены базы данных пропусков на объекты метрополитена?",
]

st.set_page_config(page_title="РАЗРАБОТКА · ИИ-помощник ИБ/ТБ", page_icon="🧪", layout="centered")

# ---------- Авторизация (п. 7.5.1 СТО-СМИБ-15) ----------
# Экран входа — первое, что видит пользователь; до успешного входа
# ничего из основного интерфейса не отрисовывается и ни одного
# обращения к Ollama/Qdrant не происходит.
current_user = auth.render_login_gate()
# История чата и анкета акта принадлежат вошедшему: после входа под другой учетной записью их не видно (24.12.2026).
if st.session_state.get("_data_owner") != current_user:
    for _k in [k for k in st.session_state if k == "messages" or str(k).startswith("act_")]:
        del st.session_state[_k]
    st.session_state["_data_owner"] = current_user
current_role = auth.get_role(current_user)  # роль читается заново на каждом прогоне
quota.set_request_context(None)


@st.cache_resource(show_spinner=False)
def _purge_interaction_log_once():
    """Удаление записей полного журнала старше срока хранения — раз за запуск процесса."""
    return quota.purge_interactions()


_purge_interaction_log_once()


@st.cache_resource(show_spinner=False)
def get_client():
    # Сервер Qdrant в контейнере (п. 7.3.2): только 127.0.0.1, API-ключ.
    return kb_store.get_client()


def collection_ready(client) -> bool:
    # Ошибку соединения не глотаем: недоступный сервер Qdrant не должен
    # выглядеть как «коллекция не найдена» (это подтолкнуло бы к ненужной
    # переиндексации) — её обрабатывает блок ниже.
    return client.collection_exists(q.COLLECTION)


@st.cache_resource(show_spinner=False)
def knowledge_base_stats():
    """Считает число проиндексированных документов и фрагментов — один раз
    за время жизни процесса streamlit (база в рамках демо не меняется)."""
    client = get_client()
    try:
        info = client.get_collection(q.COLLECTION)
        points_count = info.points_count
    except Exception:
        return None, None
    docs = set()
    try:
        offset = None
        while True:
            points, offset = client.scroll(
                collection_name=q.COLLECTION, with_payload=["source_file"],
                limit=500, offset=offset,
            )
            for p in points:
                sf = (p.payload or {}).get("source_file")
                if sf:
                    docs.add(sf)
            if offset is None:
                break
    except Exception:
        return points_count, None
    return points_count, len(docs)


def ollama_status():
    """Живая проверка на каждый прогон — локальный запрос, задержка
    пренебрежимо мала, зато статус в сайдбаре всегда актуален."""
    try:
        resp = requests.get(f"{q.OLLAMA_URL}/api/tags", timeout=2)
        resp.raise_for_status()
        names = {m.get("name", "") for m in resp.json().get("models", [])}
        have_chat = any(n == q.CHAT_MODEL or n.startswith(q.CHAT_MODEL + ":") for n in names)
        have_embed = any(n == q.EMBED_MODEL or n.startswith(q.EMBED_MODEL + ":") for n in names)
        return have_chat, have_embed
    except Exception:
        return None, None


try:
    client = get_client()
    ready = collection_ready(client)
except Exception as e:
    st.error(
        f"Не удалось подключиться к базе знаний (сервер Qdrant {kb_store.QDRANT_URL}): {e}\n\n"
        "Проверьте, что запущен Docker Desktop, затем запустите сервер: "
        "`docker compose -f qdrant/docker-compose.yml up -d` (в каталоге stage2 — сервер Qdrant общий для контуров) "
        "и обновите страницу."
    )
    st.stop()

if not ready:
    st.error(
        f"Коллекция «{q.COLLECTION}» не найдена. Сначала выполните индексацию "
        f"командой `python3 clone_collection.py` в каталоге stage3."
    )
    st.stop()

# ---------- Контроль целостности моделей (пп. 7.1.8, 7.5.6 СТО-СМИБ-15) ----------
# Проверяется один раз за сессию браузера (не на каждый rerun), чтобы не
# дёргать Ollama API на каждое взаимодействие пользователя с интерфейсом.
if "_integrity_check" not in st.session_state:
    st.session_state["_integrity_check"] = integrity.check_models([q.CHAT_MODEL, q.EMBED_MODEL])
integrity_result = st.session_state["_integrity_check"]

if not integrity_result["ok"]:
    problems = ", ".join(
        f"{d['model']} ({d['status']})"
        for d in integrity_result["details"] if d["status"] != "verified"
    )
    st.error(
        f"🚫 Контроль целостности моделей не пройден: {problems}.\n\n"
        "Согласно пп. 7.1.8 и 7.5.6 СТО–СМИБ–15, работа разрешена только с "
        "моделями, зарегистрированными в реестре (`model_registry.json`) с "
        "ожидаемым digest. Запуск остановлен.\n\n"
        "Если модель ещё не зарегистрирована — выполните `python3 "
        "register_models.py` после проверки источника. Если digest "
        "изменился осознанно (обновление модели) — `python3 "
        "register_models.py --force`."
    )
    quota.log_event("integrity_check_failed", current_user, details=problems)
    st.stop()

# ---------- Контроль целостности конфигурации и системных инструкций (пп. 7.5.6, 7.1.6) ----------
# Сверка с эталоном register_config.py при каждом прогоне, но не чаще раза
# в CONFIG_CHECK_INTERVAL секунд на процесс (нарушение не кешируется).
config_result = integrity.check_config_periodic(q.SYSTEM_PROMPT)
if not config_result["ok"]:
    if config_result["status"] == "not_registered":
        detail = "эталон конфигурации не зарегистрирован"
    else:
        detail = "изменены: " + ", ".join(config_result["changed"])
    if not st.session_state.get("_config_fail_logged"):
        quota.log_event("config_integrity_failed", current_user, details=detail)
        st.session_state["_config_fail_logged"] = True
    st.error(
        f"🚫 Контроль целостности конфигурации не пройден: {detail}.\n\n"
        "Системные инструкции модели и файлы, определяющие меры защиты, "
        "отличаются от зарегистрированного эталона (пп. 7.5.6, 7.1.6 "
        "СТО–СМИБ–15). Работа остановлена.\n\n"
        "Если изменение осознанное — администратор фиксирует его командой "
        "`python3 register_config.py --reason \"причина изменения\"`."
    )
    st.stop()
st.session_state.pop("_config_fail_logged", None)

# ---------- Контроль целостности индекса базы знаний (пп. 7.2.9, 7.5.6) ----------
index_result = kb_store.check_index_periodic(client)
if not index_result["ok"]:
    detail = ("эталон индекса не зарегистрирован" if index_result["status"] == "not_registered"
              else f"отпечаток не совпадает (точек: {index_result.get('points')}, "
                   f"в эталоне: {index_result.get('expected_points')})")
    if not st.session_state.get("_index_fail_logged"):
        quota.log_event("index_integrity_failed", current_user, details=detail)
        st.session_state["_index_fail_logged"] = True
    st.error(
        f"🚫 Контроль целостности базы знаний не пройден: {detail}.\n\n"
        "Индекс изменён в обход ingest.py, backup_kb.py или migrate_to_server.py "
        "(пп. 7.2.9, 7.5.6 СТО–СМИБ–15). Работа остановлена. Администратору: "
        "восстановить индекс из снимка (`python3 backup_kb.py list`, `restore`) "
        "или переиндексировать (`python3 ingest.py`)."
    )
    st.stop()
st.session_state.pop("_index_fail_logged", None)

if "messages" not in st.session_state:
    st.session_state.messages = []

# ---------- Сайдбар: статус, состав базы, быстрые вопросы ----------
_DOMAIN_CHOICES = {"Обе области": None, "Информационная безопасность": ["ИБ"], "Транспортная безопасность": ["ТБ"]}

with st.sidebar:
    st.radio("Область знаний", list(_DOMAIN_CHOICES), key="kb_domain",
             help="Поиск ограничивается документами выбранной области (ИБ — нормативная база ИБ, ТБ — транспортная безопасность).")
    st.markdown("### 🧪 ИИ-помощник по ИБ и ТБ")
    st.error("КОНТУР РАЗРАБОТКИ (stage3): база ИБ и ТБ, идут испытания. Не для эксплуатации.")
    st.caption(f"Вход: `{current_user}` ({current_role})")
    if st.button("Выйти", width="stretch"):
        auth.logout(explicit=True)
        st.rerun()
    st.caption("Локальный RAG-ассистент · работает полностью офлайн, без выхода в интернет")

    st.markdown("**Состояние**")
    chat_ok, embed_ok = ollama_status()
    if chat_ok is None:
        st.markdown("🔴 Ollama недоступен")
    else:
        st.markdown(f"{'🟢' if chat_ok else '🟠'} Модель ответов: `{q.CHAT_MODEL}`")
        st.markdown(f"{'🟢' if embed_ok else '🟠'} Модель эмбеддингов: `{q.EMBED_MODEL}`")
    st.markdown("🟢 База знаний (сервер Qdrant): подключена")

    points_count, docs_count = knowledge_base_stats()
    if points_count is not None:
        c1, c2 = st.columns(2)
        c1.metric("Документов", docs_count if docs_count is not None else "—")
        c2.metric("Фрагментов", points_count)

    st.markdown("**Целостность моделей**")
    _icons = {
        "verified": "✅", "mismatch": "🚫", "not_registered": "⚪",
        "not_loaded": "🚫", "ollama_unreachable": "🚫",
    }
    for d in integrity_result["details"]:
        st.caption(f"{_icons.get(d['status'], '⚪')} `{d['model']}` — {d['status']}")
    st.caption(f"Проверено при запуске сессии: {integrity_result['checked_at']}")
    st.caption(f"✅ конфигурация и системные инструкции — verified "
               f"(эталон {config_result['registered_at']}, проверка {config_result['checked_at']})")
    st.caption(f"✅ индекс базы знаний — verified ({index_result['points']} точек, "
               f"проверка {index_result['checked_at']})")

    st.markdown("**Квотирование**")
    _holder = quota.current_holder()
    if _holder.get("user"):
        st.caption(f"🟠 обрабатывается запрос пользователя `{_holder['user']}`")
    else:
        st.caption("🟢 свободно")
    st.caption(f"Лимит: {quota.RATE_LIMIT_MAX} запросов / {quota.RATE_WINDOW_SECONDS // 60} мин. на пользователя")

    st.markdown("**Фильтрация**")
    st.caption(f"🛡️ проверяются вопрос, найденные фрагменты и ответ ({len(cf.RULES)} сигнатур атак, {len(cf.sd.PATTERNS)} признаков ПДн, ИОД и секретов)")
    _qs = cf.load_quarantine_summary()
    if _qs is None:
        st.caption("⚪ проверка базы не выполнялась — `python3 scan_corpus.py`")
    elif _qs["quarantined"]:
        st.caption(f"🚫 в базе {_qs['quarantined']} подозрительных фрагм. из {_qs['scanned']} "
                   f"(проверка {_qs['generated_at']}) — в ответы не попадают")
    else:
        st.caption(f"✅ база чиста: {_qs['scanned']} фрагм. (проверка {_qs['generated_at']})")

    if current_role == "admin":
        st.markdown("**Администрирование**")
        st.toggle("Панель администратора", key="admin_view")

    st.divider()
    st.markdown("**Примеры вопросов**")
    for i, eq in enumerate(EXAMPLE_QUESTIONS):
        if st.button(eq, key=f"example_{i}", width="stretch"):
            st.session_state.trigger_question = eq
            st.rerun()

    st.divider()
    if st.button("🗑️ Очистить историю", width="stretch"):
        st.session_state.messages = []
        st.rerun()

    st.caption(
        "Рабочий прототип для апробации. Ответы формируются строго по "
        "индексированным документам; при отсутствии ответа модель обязана "
        "сообщить об этом явно."
    )

# ---------- Панель администратора (только роль admin) ----------
if current_role == "admin" and st.session_state.get("admin_view"):
    admin_panel.render(current_user, q.SYSTEM_PROMPT, [q.CHAT_MODEL, q.EMBED_MODEL])
    st.stop()

# ---------- Основная область: заголовок и история чата ----------
st.title("🛡️ ИИ-помощник по документам ИБ и ТБ")
st.caption(
    f"Локальный RAG по открытой нормативной базе ИБ и ТБ · модель {q.CHAT_MODEL} · "
    f"эмбеддинги {q.EMBED_MODEL} · всё выполняется на этом компьютере, без выхода в интернет."
)

def render_answer_with_inline_warnings(
    answer, level_mismatches, reused_citations, document_mismatches=None, coverage_warning=""
):
    """Показывает ответ по абзацам и сразу под тем абзацем, где обнаружено
    несоответствие уровня, повторное использование одного источника под
    разными уровнями, или подмена документа (модель называет не тот
    документ, что процитирован), выводит предупреждение — вместо одного
    общего блока в конце всего ответа. coverage_warning — отдельный,
    самый серьёзный случай (модель вообще не процитировала ни одного
    источника через [N]) — он не привязан к конкретному абзацу и
    показывается один раз, ПЕРЕД всем ответом, как более заметное
    предупреждение (st.error, а не st.warning)."""
    if coverage_warning:
        st.error(f"🚫 {coverage_warning}")

    document_mismatches = document_mismatches or []
    mismatches_by_para: dict = {}
    for para_i, idx, label, ctx_level, reason in level_mismatches:
        mismatches_by_para.setdefault(para_i, []).append(
            f"[{idx}] {label}: текст говорит про «{ctx_level}-й уровень», но {reason}"
        )
    reused_by_para: dict = {}
    for para_i, idx, label, ctx_level, levels_seen in reused_citations:
        levels_str = ", ".join(levels_seen)
        reused_by_para.setdefault(para_i, []).append(
            f"[{idx}] {label}: процитирован под «{ctx_level}-й уровень», но этот же "
            f"источник уже встречался в ответе под уровнями: {levels_str}"
        )
    doc_mismatches_by_para: dict = {}
    for para_i, idx, label, claimed, doc_num_label in document_mismatches:
        doc_mismatches_by_para.setdefault(para_i, []).append(
            f"[{idx}] {label}: в тексте упомянут документ №{claimed}, но источник за "
            f"меткой — документ №{doc_num_label}"
        )

    paragraphs = answer.split("\n\n")
    for para_i, para in enumerate(paragraphs):
        st.markdown(para)
        if para_i in mismatches_by_para:
            st.warning(
                "⚠️ Похоже, модель привязала фрагмент не к тому уровню/категории "
                "(сверено по метаданным источника, а не по словам модели):\n\n"
                + "\n".join(f"- {line}" for line in mismatches_by_para[para_i])
            )
        if para_i in reused_by_para:
            st.warning(
                "⚠️ Один и тот же источник процитирован под разными уровнями в "
                "этом ответе:\n\n"
                + "\n".join(f"- {line}" for line in reused_by_para[para_i])
            )
        if para_i in doc_mismatches_by_para:
            st.warning(
                "⚠️ Похоже, модель называет один документ, а процитированный "
                "фрагмент относится к другому (сверено по номеру документа в "
                "метаданных):\n\n"
                + "\n".join(f"- {line}" for line in doc_mismatches_by_para[para_i])
            )


def render_perf(llm_metrics, duration_ms):
    """Показатели генерации под ответом — только администратору (п. 7.5.9)."""
    if current_role != "admin" or not llm_metrics:
        return
    st.caption(q.format_metrics(llm_metrics) + (f"; запрос целиком {duration_ms / 1000:.0f} с" if duration_ms else ""))


def render_sources(sources, used, suspicious):
    with st.expander(f"📎 Источники ({len(sources)})"):
        for i, s in enumerate(sources, start=1):
            score_str = (f"{s['score']:.3f}" if s["score"] is not None
                         else "найден по словам вопроса" if s.get("via") == "lexical"
                         else "🤖 добавлен агентом" if str(s.get("via") or "").startswith("agent") else "подтянут по документу")
            mark = "✅" if i in used else "⚪"
            st.markdown(f"{mark} **[{i}]** {s['citation']}  _(score: {score_str})_")
    if suspicious:
        st.warning(
            "⚠️ Модель упомянула следующее самостоятельно, в обход системы меток "
            "[N] — это НЕ подтверждено кодом и требует ручной проверки по "
            "первоисточнику:\n\n" + "\n".join(f"- «{s}»" for s in suspicious)
        )


trigger = st.session_state.pop("trigger_question", None)
typed = st.chat_input("Задайте вопрос по нормативной базе ИБ и ТБ…")
question = typed or trigger

# ---------- Вкладки ----------
# Вкладка актов выводится до чата и работает как отдельный фрагмент: действия в анкете не прерывают ответ модели.
# Поле вопроса закреплено внизу страницы; на вкладке актов оно скрыто.
tab_chat, tab_acts = st.tabs(["💬 Вопросы по документам", "📄 Акты классификации"])
st.html("""<style>.stApp:has([data-testid="stTab"]:nth-of-type(2)[aria-selected="true"]) [data-testid="stBottom"] {display: none;}</style>""")
with tab_acts:
    acts_tab.render(current_user)

with tab_chat:
    if not st.session_state.messages:
        st.info("👋 Задайте вопрос по нормативной базе ИБ и ТБ внизу или выберите пример слева.")

    for msg in st.session_state.messages:
        avatar = ASSISTANT_AVATAR if msg["role"] == "assistant" else USER_AVATAR
        with st.chat_message(msg["role"], avatar=avatar):
            if msg["role"] == "assistant" and "sources" in msg:
                render_answer_with_inline_warnings(
                    msg["content"],
                    msg.get("level_mismatches", []),
                    msg.get("reused_citations", []),
                    msg.get("document_mismatches", []),
                    msg.get("coverage_warning", ""),
                )
                render_sources(msg["sources"], msg["used"], msg["suspicious"])
                render_perf(msg.get("llm"), msg.get("duration_ms"))
            else:
                st.markdown(msg["content"])

    if question:
        st.session_state.messages.append({"role": "user", "content": question})
        with st.chat_message("user", avatar=USER_AVATAR):
            st.markdown(question)

        username = current_user
        question_logged = cf.redact_for_log(question)  # без значений ПДн/ИОД (п. 7.5.5)
        request_id = quota.new_request_id()
        quota.set_request_context(request_id)
        t_start = time.time()

        # ---------- Квотирование и регистрация событий (пп. 7.5.4, 7.5.5) ----------
        allowed_rate, rate_count = quota.check_rate_limit(username)
        if not allowed_rate:
            quota.log_event("query_blocked_rate_limit", username, question=question, window_count=rate_count)
            quota.log_interaction(request_id, username, question_logged, "rate_limited")
            msg = (
                f"🚫 Превышен лимит запросов ({quota.RATE_LIMIT_MAX} за "
                f"{quota.RATE_WINDOW_SECONDS // 60} мин.). Подождите и повторите."
            )
            with st.chat_message("assistant", avatar=ASSISTANT_AVATAR):
                st.error(msg)
            st.session_state.messages.append({"role": "assistant", "content": msg})
            st.stop()

        # ---------- Фильтрация входных данных (п. 7.5.3, угроза № 7) ----------
        input_verdict = cf.check_input(question)
        if input_verdict.blocked:
            quota.log_event("input_blocked", username, question=question, rules=input_verdict.rule_ids())
            quota.log_interaction(request_id, username, question_logged, "input_blocked", rules=input_verdict.rule_ids())
            msg = cf.input_block_message(input_verdict)
            with st.chat_message("assistant", avatar=ASSISTANT_AVATAR):
                st.error(msg)
            st.session_state.messages.append({"role": "assistant", "content": msg})
            st.stop()
        if input_verdict.flagged:
            quota.log_event("input_flagged", username, question=question, rules=input_verdict.rule_ids())
        question_for_model = input_verdict.text  # без невидимых символов

        if not quota.try_acquire(username):
            holder = quota.current_holder()
            quota.log_event("query_blocked_busy", username, question=question, holder=holder.get("user"))
            quota.log_interaction(request_id, username, question_logged, "busy")
            msg = "🚫 Система сейчас обрабатывает другой запрос. Подождите завершения и повторите."
            with st.chat_message("assistant", avatar=ASSISTANT_AVATAR):
                st.warning(msg)
            st.session_state.messages.append({"role": "assistant", "content": msg})
            st.stop()

        quota.log_event("query_submitted", username, question=question, window_count=rate_count,
                        domain=st.session_state.get("kb_domain", "Обе области"))
        try:
            with st.chat_message("assistant", avatar=ASSISTANT_AVATAR):
                with st.spinner("Ищу в базе знаний и формирую ответ…"):
                    try:
                        results = q.retrieve(client, question_for_model, domains=_DOMAIN_CHOICES[st.session_state.get("kb_domain", "Обе области")])
                    except Exception as e:
                        error_text = f"Ошибка при обращении к Ollama/Qdrant на этапе поиска: {e}"
                        st.error(error_text)
                        st.session_state.messages.append({"role": "assistant", "content": error_text})
                        quota.log_event("query_failed", username, stage="retrieve", error=str(e),
                                        duration_ms=int((time.time() - t_start) * 1000))
                        quota.log_interaction(request_id, username, question_logged, "failed", error=str(e))
                        st.stop()

                    # ---------- Проверка найденных фрагментов (п. 7.5.3, угроза № 2а) ----------
                    results, dropped = cf.screen_results(results)
                    if dropped:
                        quota.log_event(
                            "retrieval_chunks_filtered", username, count=len(dropped),
                            chunks=[{"citation": r.payload.get("citation"), "rules": v.rule_ids()}
                                    for r, v in dropped],
                        )
                        st.warning(
                            f"🛡️ {len(dropped)} найденн. фрагмент(ов) исключено из ответа: в тексте "
                            "обнаружены признаки внедрённых инструкций. Администратору: "
                            "`python3 scan_corpus.py`."
                        )

                    if not results:
                        answer_text = "Ничего не найдено в индексе по этому вопросу."
                        st.markdown(answer_text)
                        st.session_state.messages.append({"role": "assistant", "content": answer_text})
                        quota.log_event("query_completed", username, results_count=0,
                                        duration_ms=int((time.time() - t_start) * 1000))
                        quota.log_interaction(request_id, username, question_logged, "completed", answer=answer_text,
                                              duration_ms=int((time.time() - t_start) * 1000))
                    else:
                        context = q.build_context(results)
                        try:
                            raw_answer, llm_metrics = q.call_chat_with_metrics(context, question_for_model)
                        except Exception as e:
                            error_text = f"Ошибка при обращении к модели {q.CHAT_MODEL} через Ollama: {e}"
                            st.error(error_text)
                            st.session_state.messages.append({"role": "assistant", "content": error_text})
                            quota.log_event("query_failed", username, stage="call_chat", error=str(e),
                                            duration_ms=int((time.time() - t_start) * 1000))
                            quota.log_interaction(request_id, username, question_logged, "failed", error=str(e))
                            st.stop()

                        # ---------- Фильтрация выходных данных (п. 7.5.3) ----------
                        output_verdict = cf.check_output(raw_answer, q.SYSTEM_PROMPT, question=question_for_model, context=context)
                        if output_verdict.flagged:
                            quota.log_event(
                                "output_blocked" if output_verdict.blocked else "output_sanitized",
                                username, rules=output_verdict.rule_ids(),
                            )
                        if output_verdict.blocked:
                            # Заблокированный ответ сохраняется целиком — это свидетельство для разбора инцидента.
                            quota.log_interaction(request_id, username, question_logged, "output_blocked",
                                                  answer=raw_answer, rules=output_verdict.rule_ids(),
                                                  duration_ms=int((time.time() - t_start) * 1000))
                            st.error(cf.OUTPUT_BLOCK_MESSAGE)
                            st.session_state.messages.append(
                                {"role": "assistant", "content": cf.OUTPUT_BLOCK_MESSAGE})
                            st.stop()
                        raw_answer = output_verdict.text

                        final_answer, used = q.substitute_citations(raw_answer, results)
                        suspicious = q.find_freeform_references(final_answer)
                        level_mismatches = q.find_level_mismatches(final_answer, results)
                        reused_citations = q.find_reused_citations(final_answer, results)
                        document_mismatches = q.find_document_mismatches(final_answer, results)
                        coverage_warning = q.citation_coverage_warning(used, results)
                        sources = [{"citation": r.payload["citation"], "score": r.score, "via": r.payload.get("_via")} for r in results]

                        render_answer_with_inline_warnings(
                            final_answer, level_mismatches, reused_citations,
                            document_mismatches, coverage_warning,
                        )
                        render_sources(sources, used, suspicious)
                        duration_ms = int((time.time() - t_start) * 1000)
                        render_perf(llm_metrics, duration_ms)

                        st.session_state.messages.append({
                            "llm": llm_metrics,
                            "duration_ms": duration_ms,
                            "role": "assistant",
                            "content": final_answer,
                            "sources": sources,
                            "used": used,
                            "suspicious": suspicious,
                            "level_mismatches": level_mismatches,
                            "reused_citations": reused_citations,
                            "document_mismatches": document_mismatches,
                            "coverage_warning": coverage_warning,
                        })
                        quota.log_event(
                            "query_completed", username, results_count=len(results),
                            coverage_warning=bool(coverage_warning),
                            document_mismatches=len(document_mismatches),
                            duration_ms=duration_ms, llm=llm_metrics,
                        )
                        # Показатели штатного функционирования (п. 7.5.9): выход за порог — событие безопасности.
                        if duration_ms > q.PERF_TOTAL_THRESHOLD_MS:
                            quota.log_event("performance_threshold_exceeded", username, duration_ms=duration_ms,
                                            threshold_ms=q.PERF_TOTAL_THRESHOLD_MS,
                                            # п. 7.5.9 (ред. от 13.12.2026): до уточнения порогов —
                                            # эксплуатационное событие для анализа, не событие ИБ
                                            category="operational")
                        if llm_metrics.get("ctx_saturated"):
                            quota.log_event("context_window_saturated", username,
                                            prompt_tokens=llm_metrics["prompt_tokens"], num_ctx=llm_metrics["num_ctx"])
                        quota.log_interaction(
                            request_id, username, question_logged, "completed", answer=final_answer,
                            sources=[s["citation"] for s in sources], cited=sorted(used),
                            input_flags=input_verdict.rule_ids(),
                            output_flags=output_verdict.rule_ids(),
                            warnings={"freeform": len(suspicious), "level": len(level_mismatches),
                                      "reused": len(reused_citations), "document": len(document_mismatches),
                                      "coverage": bool(coverage_warning)},
                            duration_ms=duration_ms, llm=llm_metrics,
                        )
        finally:
            quota.release()
            quota.set_request_context(None)

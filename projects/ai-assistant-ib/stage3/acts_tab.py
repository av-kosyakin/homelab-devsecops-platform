"""
acts_tab.py — вкладка «Акты классификации» ИИ-помощника. Модель, Qdrant и поиск не используются: уровень защищенности
ПДн (ПП № 1119) и класс защищенности ИС (приказ ФСТЭК № 117) вычисляются по правилам (acts_rules.py), docx собирается
по шаблонам из папки templates/.

Вкладка — отдельный фрагмент Streamlit: действия в анкете не прерывают ответ модели. Но расчет в этом же окне ждет
окончания ответа; чтобы работать одновременно, вкладку открывают во втором окне браузера (проверено 24.12.2026). Введенные данные хранятся только в сессии браузера; в журнал событий пишутся факт формирования акта и его
контрольная сумма.
"""
import copy
import datetime as dt
import hashlib
import re

import pandas as pd
import streamlit as st

import acts_build as ab
import acts_rules as ar
import quota

CAT_KEYS = list(ar.CATS)
TEXT_FIELDS = [("организация", "Организация, как в акте"), ("город", "Город"), ("система", "Полное наименование системы"), ("сокращение", "Сокращение системы (далее – …)"),
               ("приказ_1119", "Приказ о комиссии по ПДн: дата и номер"), ("приказ_117", "Приказ о комиссии по классу: дата и номер")]
FLAGS = ("дсп", "есть_пдн", "зокии", "справка")
BLANK = {k: "" for k, _ in TEXT_FIELDS} | {"утверждает_должность": "", "утверждает_фио": "", "год": dt.date.today().year, "тип_угроз": None, "категории": {},
         "комиссия": [{"роль": r, "должность": "", "фио": ""} for r in ab.ROLES], "оценки": [], "тип_системы": ab.SYSTEM_TYPES[0], "масштаб": None,
         "дсп": False, "есть_пдн": False, "зокии": False, "класс_итки": None, "справка": True}


def val(x) -> str:
    return "" if x is None or (isinstance(x, float) and pd.isna(x)) else str(x).strip()


def load_form(f: dict):
    """Заполнить виджеты значениями анкеты. Таблицам нужен новый ключ: иначе останутся прежние правки."""
    s = st.session_state
    s["act_ver"] = s.get("act_ver", 0) + 1
    for k in [k for k, _ in TEXT_FIELDS] + ["утверждает_должность", "утверждает_фио", "год", "тип_угроз", "тип_системы", "масштаб", *FLAGS]:
        s["act_f_" + k] = f[k]
    s["act_f_класс_итки"] = f["класс_итки"] or 0
    for c in CAT_KEYS:
        v = f["категории"].get(c, {})
        s[f"act_cat_{c}"], s[f"act_emp_{c}"], s[f"act_oth_{c}"] = bool(v), bool(v.get("employees")), int(v.get("others", 0))
    s["act_df_com"] = pd.DataFrame(f["комиссия"], columns=["роль", "фио", "должность"])
    s["act_scores"] = {i: e for i, e in enumerate(f["оценки"], 1)}


def offer(user: str, system: str, title: str, result: str, basis: str, notes: list, build, fname: str, event: str):
    st.success(f"**{result}**  \n{basis}")
    for n in notes:
        st.warning(n)
    data, missing = build()
    if missing:
        st.info("Не заполнено: " + ", ".join(m.split(".")[-1].replace("_", " ") for m in missing) + ". В файле эти места выделены желтым.")
    name = re.sub(r"[^\w .-]", " ", val(system), flags=re.UNICODE)
    name = re.sub(r"\s+", " ", name).strip()[:60].strip() or "без названия"
    st.download_button(("Скачать черновик: " if missing else "Скачать: ") + title, data, file_name=f"{fname} - {name}.docx", key=event, type="primary", on_click=lambda: quota.log_event(
        event, user, draft=bool(missing), rules=ar.RULES_VERSION, sha256_8=hashlib.sha256(data).hexdigest()[:8]),
        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document")


@st.fragment
def render(user: str):
    s = st.session_state
    # после панели администратора Streamlit забывает значения скрытых полей — восстанавливаем последнюю анкету
    if "act_ver" not in s or "act_f_организация" not in s:
        load_form(copy.deepcopy(s.get("act_saved", BLANK)))
    # поля скрытого раздела (например, снят выбор одного из актов) не забываются
    for k in list(s):
        if str(k).startswith(("act_f_", "act_cat_", "act_emp_", "act_oth_")):
            s[k] = s[k]
    ver = s["act_ver"]
    st.write("Заполните анкету. Уровень и класс вычисляются по правилам документов, каждый вывод сопровождается ссылкой на пункт. "
             "Модель ИИ здесь не используется.")
    st.error("Контур разработки: вводите только вымышленные данные.")
    c1, c2, _ = st.columns([2, 2, 3])
    c1.button("Заполнить примером", key="act_example", width="stretch", on_click=load_form, args=(copy.deepcopy(ab.EXAMPLE),))
    c2.button("Очистить анкету", key="act_clear", width="stretch", on_click=load_form, args=(copy.deepcopy(BLANK),))
    which = st.pills("Какие акты нужны", ["ПДн: ПП № 1119", "Класс системы: приказ № 117"], selection_mode="multi",
                     default=["ПДн: ПП № 1119", "Класс системы: приказ № 117"], key="act_which") or []
    want_1119, want_117 = "ПДн: ПП № 1119" in which, "Класс системы: приказ № 117" in which

    form = {}
    cats, marks = {}, []
    st.subheader("1. Система и комиссия")
    c1, c2 = st.columns(2)
    for i, (k, label) in enumerate(TEXT_FIELDS):
        form[k] = (c1 if i % 2 == 0 else c2).text_input(label, key="act_f_" + k, max_chars=300)
    c1, c2, c3 = st.columns([5, 3, 2])
    form["утверждает_должность"] = c1.text_input("Кто утверждает: должность", key="act_f_утверждает_должность", max_chars=300)
    form["утверждает_фио"] = c2.text_input("Фамилия И.О.", key="act_f_утверждает_фио", max_chars=100)
    form["год"] = c3.number_input("Год акта", min_value=2020, max_value=2100, step=1, key="act_f_год")
    st.caption("Комиссия. Номер эксперта присваивается по порядку: председатель, заместитель, члены комиссии. Фамилия в виде «Образцов П.П.»")
    com = st.data_editor(st.session_state["act_df_com"], key=f"act_com_{ver}", num_rows="dynamic", width="stretch", hide_index=True, column_config={
        "роль": st.column_config.SelectboxColumn("Роль", options=ab.ROLES), "фио": st.column_config.TextColumn("Фамилия И.О."), "должность": st.column_config.TextColumn("Должность", width="large")})
    form["комиссия"] = [{k: val(r[k]) for k in ("роль", "должность", "фио")} for r in com.to_dict("records") if val(r["должность"]) or val(r["фио"])]
    experts = ab.ordered(form["комиссия"])
    if len(experts) < len(form["комиссия"]):
        st.warning("У части комиссии не указана роль: эти строки в акт не попадут.")
    form["справка"] = st.checkbox("Добавить после акта справку: как получен результат", key="act_f_справка")

    if want_1119:
        st.subheader("2. Персональные данные (ПП № 1119)")
        form["тип_угроз"] = st.radio("Тип актуальных угроз. Если актуальны несколько типов, выберите меньший номер", [1, 2, 3], key="act_f_тип_угроз",
                                     format_func=lambda t: "Угрозы " + ar.THREATS[t], index=None)
        for c in CAT_KEYS:
            if st.checkbox(ar.CATS[c].capitalize(), key=f"act_cat_{c}"):
                a, b = st.columns(2)
                cats[c] = {"employees": a.checkbox("данные сотрудников оператора", key=f"act_emp_{c}"),
                           "others": int(b.number_input("Субъектов, не являющихся сотрудниками", min_value=0, step=1000, key=f"act_oth_{c}"))}
        empty = [ar.CATS[c] for c, v in cats.items() if not v["employees"] and not v["others"]]
        if form["тип_угроз"] is None or not cats:
            st.info("Выберите тип угроз и хотя бы одну категорию персональных данных.")
        elif empty:
            st.info("Укажите, чьи это данные: " + "; ".join(empty) + ".")
        else:
            res = ar.calc_1119(form["тип_угроз"], cats)
            offer(user, form["система"], "акт по ПДн", f"{res['level']}-й уровень защищенности персональных данных",
                  "Основание: " + ", ".join(dict.fromkeys(r["ref"] for r in res["decisive"])) + " Требований (ПП № 1119)", res["notes"],
                  lambda: ab.build_1119(form | {"категории": cats}, res), "Акт ПДн", "act_1119_generated")

    if want_117:
        st.subheader(("3" if want_1119 else "2") + ". Класс защищенности (приказ ФСТЭК №\u00a0117)")
        form["тип_системы"] = st.selectbox("Тип информационной системы", ab.SYSTEM_TYPES, key="act_f_тип_системы")
        form["масштаб"] = st.radio("Масштаб системы", ar.SCALES, key="act_f_масштаб", index=None, format_func=lambda s: f"{s.capitalize()}: {ar.SCALE_TEXT[s]}")
        st.caption(f"Оценки экспертов по шкале от 0 до {ar.SCORE_MAX}: {ar.SCALE_NOTE}")
        if experts:
            if st.session_state.get("act_n_exp") != (ver, len(experts)):      # состав изменился — переносим уже введенные оценки
                if st.session_state.get("act_n_exp", (None,))[0] == ver:
                    st.session_state["act_scores"] = st.session_state["act_scores_live"]
                st.session_state["act_n_exp"] = (ver, len(experts))
            old = st.session_state["act_scores"]
            # строки следуют за составом комиссии; введенные оценки хранятся по номеру эксперта
            df = pd.DataFrame([[f"Эксперт {e['номер']}: {e['фио']}"] + [old.get(e["номер"], {}).get(k) for k in ar.PROPS] for e in experts],
                              columns=["Эксперт", *[n.capitalize() for n in ar.PROPS.values()]]).astype({n.capitalize(): "Int64" for n in ar.PROPS.values()})
            got = st.data_editor(df, key=f"act_marks_{ver}_{len(experts)}", width="stretch", hide_index=True, disabled=["Эксперт"],
                                 column_config={n.capitalize(): st.column_config.NumberColumn(n.capitalize(), min_value=0, max_value=ar.SCORE_MAX, step=1, format="%d") for n in ar.PROPS.values()})
            marks = [{k: None if pd.isna(r[n.capitalize()]) else int(r[n.capitalize()]) for k, n in ar.PROPS.items()} for r in got.to_dict("records")]
            st.session_state["act_scores_live"] = {**old, **dict(enumerate(marks, 1))}
        c1, c2 = st.columns(2)
        form["дсп"] = c1.checkbox("Есть информация с пометкой ДСП", key="act_f_дсп")
        form["есть_пдн"] = c1.checkbox("Обрабатываются персональные данные", key="act_f_есть_пдн")
        form["зокии"] = c1.checkbox("Значимый объект КИИ", key="act_f_зокии")
        form["класс_итки"] = c2.selectbox("Класс инфраструктуры, на которой работает система", [0, 1, 2, 3], key="act_f_класс_итки", format_func=lambda x: f"К{x}" if x else "не применяется") or None
        problems = []
        if not experts:
            problems.append("заполните состав комиссии")
        elif any(None in m.values() for m in marks):
            problems.append("поставьте оценки всех экспертов по трем свойствам")
        if not form["масштаб"]:
            problems.append("укажите масштаб системы")
        if problems:
            st.info("Чтобы рассчитать класс: " + "; ".join(problems) + ".")
        else:
            form["оценки"] = marks
            res2 = ar.calc_experts(marks, form["масштаб"], form["дсп"], form["класс_итки"])
            avg = "; ".join(f"{ar.PROPS[k]} {v['avg']:.2f} → {v['name']}".replace(".", ",") for k, v in res2["props"].items())
            offer(user, form["система"], "акт классификации", f"Класс защищенности К{res2['cls']}", f"Средние оценки: {avg}.  \nУЗ {res2['uz']}, масштаб {form['масштаб']} (пункты 3 и 7 приложения)", res2["notes"],
                  lambda: ab.build_117(form, res2), "Акт классификации", "act_117_generated")

    # анкета для восстановления: разделы, которых сейчас нет на экране, берутся из прежней
    s["act_saved"] = s.get("act_saved", BLANK) | {k: v for k, v in form.items() if k in BLANK} | (
        {"категории": cats} if want_1119 else {}) | ({"оценки": marks} if want_117 and experts else {})

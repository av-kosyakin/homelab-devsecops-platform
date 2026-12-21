"""
lexical_search.py — поиск по словам (BM25) поверх фрагментов базы знаний,
дополняющий векторный поиск bge-m3 (гибридный поиск).

Зачем: испытания 15.12.2026 (контрольный набор, Q15, Q16) показали, что
векторный поиск ставит короткие фрагменты-определения ГОСТ ниже соседних
пунктов того же стандарта, а точные признаки вопроса — номер документа
(«ГОСТ Р 71476»), термин, число — им не учитываются. BM25 учитывает их
напрямую. Словарь синонимов связывает слова вопроса с формулировками
нормативных актов («Роскомнадзор» → «уполномоченный орган по защите прав
субъектов персональных данных», Q04).

Индекс строится в памяти по всем фрагментам коллекции при первом запросе
(≈4 тыс. фрагментов — около секунды) и перестраивается после переиндексации
(смена зарегистрированного эталона индекса).
"""
import math
import re
from collections import Counter, defaultdict
from typing import Dict, List, Tuple

K1, B = 1.5, 0.75
STEM_LEN = 5          # усечение слов до 5 букв — грубая, но устойчивая «основа» для русского языка
_TOKEN_RE = re.compile(r"[a-zа-я0-9]+")
_STOP = set("""и в во на по с со к ко о об от до из за для при или а но не ни же ли бы
как что это так также его ее их они она оно он мы вы ты то та те тот этот эта эти
все всех весь быть был была были есть какой какая какие каков какое который которая которые
согласно соответствии чем где когда кто чего ему ней них нем нём такое
под каким каких какую сколько ли""".split())

# Ссылка на документ в вопросе: «ГОСТ Р 50922-2006», «152-ФЗ», «приказ ФСТЭК № 117»,
# «Указ № 250», «ПП 1119». Номер не участвует в оценке текста (он есть в заголовке
# каждого фрагмента документа и потому ничего не различает), а ограничивает поиск
# фрагментами этого документа.
# «№» после NFKC-нормализации фильтром входа становится «No» (дефект найден 20.12.2026: ограничение
# поиска по названному документу не срабатывало для вопросов вида «приказ № 117»).
_DOC_REF_RE = re.compile(
    r"(?i)(?:гост(?:\s*р)?(?:\s*исо/?мэк)?\s*|№\s*|no\.?\s*|n\s*)(\d{2,5}(?:\.\d)?)|(\d{2,4})\s*-\s*фз")
_DOC_WORDS = {"гост", "фз", "приказ", "прика", "фстэк", "фсб", "указ", "указа", "поста", "прави", "закон", "федер", "росси"}
# Вопрос об определении понятия: усиливаются фрагменты, текст которых НАЧИНАЕТСЯ с термина
_DEF_INTENT_RE = re.compile(r"(?i)что\s+(?:такое|считается|понимается)|как\w*\s+(?:\S+\s+){0,6}?определя|определени|понятие|кто\s+является")
_INTENT_STEMS = {"опред", "поним", "счита", "являе", "понят", "такое"}

# Синонимы: ключ (в нижнем регистре, ищется как слово или начало слова в вопросе) →
# формулировка нормативного акта. glossary=True — пояснение показывается модели
# как справка о терминах вопроса (не источник для цитирования).
SYNONYMS: List[Tuple[str, str, bool]] = [
    ("роскомнадзор", "уполномоченный орган по защите прав субъектов персональных данных", True),
    ("утечк", "неправомерной или случайной передачи предоставления распространения доступа персональных данных инцидент", False),
]

# Сокращения (21.12.2026): словарь abbreviations.json, распознавание без учета регистра и пробелов внутри
# («зокии», «ЗОКИИ», «ЗО КИИ»). Полное наименование добавляется к запросу поиска, модели — справка о термине.
_ABBR_PATH = __import__("pathlib").Path(__file__).with_name("abbreviations.json")


def _load_abbreviations() -> List[Tuple[str, str, "re.Pattern"]]:
    try:
        items = __import__("json").loads(_ABBR_PATH.read_text(encoding="utf-8"))["items"]
    except Exception:
        return []
    out = []
    for it in sorted(items, key=lambda x: -len(x["abbr"])):
        forms = []
        for v in [it["abbr"], *it.get("variants", [])]:
            parts = [re.escape(x) for x in re.split(r"[\s.\-]+", v.lower().replace("ё", "е")) if x]
            forms.append(r"[\s.\-]*".join(parts))
        rx = re.compile(r"(?<![а-яa-z0-9])(?:" + "|".join(forms) + r")(?![а-яa-z0-9])")
        out.append((it["abbr"], it["full"], rx))
    return out


# IB_NO_ABBR=1 — словарь отключен (для сравнительного прогона «без словаря»)
ABBREVIATIONS = [] if __import__("os").environ.get("IB_NO_ABBR") else _load_abbreviations()


def abbreviations_in(question: str) -> List[Tuple[str, str]]:
    q = (question or "").lower().replace("ё", "е")
    return [(a, full) for a, full, rx in ABBREVIATIONS if rx.search(q)]


def _norm(text: str) -> str:
    return (text or "").lower().replace("ё", "е")


def tokenize(text: str) -> List[str]:
    out = []
    for w in _TOKEN_RE.findall(_norm(text)):
        if w in _STOP or (len(w) < 2 and not w.isdigit()):
            continue
        out.append(w if w.isdigit() or len(w) <= STEM_LEN else w[:STEM_LEN])
    return out


def expand(question: str) -> Tuple[str, List[str]]:
    """Вопрос, дополненный формулировками НПА и полными наименованиями сокращений, и пояснения для модели.
    Уже присутствующая в вопросе формулировка повторно не добавляется."""
    q = _norm(question)
    words = set(_TOKEN_RE.findall(q))
    extra, notes = [], []
    for key, phrase, gloss in SYNONYMS:
        hit = key in words if len(key) <= 3 else any(w.startswith(key) for w in words)
        if hit and _norm(phrase) not in q:
            extra.append(phrase)
            if gloss and phrase not in " ".join(notes):
                notes.append(f"«{key.upper() if len(key) <= 4 else key.capitalize()}» в вопросе — это {phrase}")
    for abbr, full in abbreviations_in(question):
        if _norm(full) not in q and full not in extra:
            extra.append(full)
        note = f"«{abbr}» — {full}"
        # справка модели — только если сокращение написано не в каноническом виде («зокии», «ИспДн»):
        # «КИИ», «ФСТЭК» модель распознает сама, лишние строки в запросе не нужны
        if abbr not in (question or "") and note not in notes:
            notes.append(note)
    return question + (" " + " ".join(extra) if extra else ""), notes


def glossary_note(question: str) -> str:
    """Строка-справка для модели (пустая, если терминов нет)."""
    _, notes = expand(question)
    if not notes:
        return ""
    return ("Справка о терминах вопроса (для понимания вопроса, не является источником и не цитируется): "
            + "; ".join(notes) + ".\n\n")


class BM25:
    def __init__(self, docs: List[Tuple[object, dict, List[str]]]):
        self.ids = [d[0] for d in docs]
        self.payloads = [d[1] for d in docs]
        self.lens = [len(d[2]) for d in docs]
        self.avg = sum(self.lens) / max(1, len(self.lens))
        self.tf = [Counter(d[2]) for d in docs]
        df = Counter()
        for c in self.tf:
            df.update(c.keys())
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}
        self.postings: Dict[str, List[int]] = defaultdict(list)
        for i, c in enumerate(self.tf):
            for t in c:
                self.postings[t].append(i)

    def search(self, query_tokens: List[str], limit: int, allowed=None) -> List[Tuple[int, float]]:
        scores: Dict[int, float] = defaultdict(float)
        for t in set(query_tokens):
            idf = self.idf.get(t)
            if idf is None:
                continue
            for i in self.postings[t]:
                if allowed is not None and i not in allowed:
                    continue
                f = self.tf[i][t]
                scores[i] += idf * f * (K1 + 1) / (f + K1 * (1 - B + B * self.lens[i] / self.avg))
        return sorted(scores.items(), key=lambda x: -x[1])[:limit]


def doc_text(payload: dict) -> str:
    # Метка пункта участвует в поиске, название документа — нет (см. _DOC_REF_RE).
    return f"{payload.get('label', '')} {payload.get('text', '')}"


def doc_refs(question: str) -> List[str]:
    out = []
    for m in _DOC_REF_RE.finditer(question or ""):
        num = (m.group(1) or m.group(2) or "").split(".")[0]
        if num and not (len(num) == 4 and num.startswith(("19", "20"))):   # год, а не номер
            out.append(num)
    return out


_cache = {"key": None, "index": None}


def _cache_key(client):
    try:
        import integrity
        idx = integrity.load_registry().get("index") or {}
        return (idx.get("registered_at"), idx.get("points"))
    except Exception:
        return None


def get_index(client, collection: str = "ib_docs_dev") -> BM25:
    key = _cache_key(client)
    if _cache["index"] is None or key != _cache["key"] or key is None:
        import kb_store
        docs = [(p.id, p.payload, tokenize(doc_text(p.payload)))
                for p in kb_store.iter_points(client, collection, with_vectors=False)]
        _cache.update(key=key, index=BM25(docs))
    return _cache["index"]


def rank(idx: BM25, question: str, limit: int = 10) -> List[Tuple[int, float]]:
    """Индексы фрагментов и оценки: BM25 по тексту, ограничение по названному
    документу, усиление фрагментов-определений для вопросов «что такое…»."""
    refs = doc_refs(question)
    allowed = None
    if refs:
        rx = re.compile(r"(?<!\d)(?:" + "|".join(map(re.escape, refs)) + r")(?!\d)")
        allowed = {i for i, p in enumerate(idx.payloads) if rx.search(p.get("source_file", "") or "")} or None
    expanded, _ = expand(question)
    toks = [t for t in tokenize(expanded) if t not in _DOC_WORDS and t not in refs and not (t.isdigit() and len(t) == 4)]
    is_def = bool(_DEF_INTENT_RE.search(question or ""))
    hits = idx.search(toks, 1000 if is_def else max(limit * 5, 50), allowed)
    if is_def:
        term = [t for t in toks if t not in _INTENT_STEMS]
        if term:
            boosted = []
            for i, sc in hits:
                start = (idx.payloads[i].get("text") or "")[:160]
                defined = [t for t in tokenize(re.split(r"[;:]|\s[-–—]\s", start, maxsplit=1)[0]) if not t.isdigit()]
                head = [t for t in tokenize(start) if not t.isdigit()]
                if defined == term:
                    sc *= 4.0          # определяемый термин совпадает: «2.1.1 защита информации; ЗИ: …»
                elif defined and len(defined) <= 3 and defined == term[:len(defined)]:
                    sc *= 3.0          # «2) оператор - …» на вопрос об «операторе персональных данных»
                elif head[:len(term)] == term:
                    sc *= 2.0          # фрагмент начинается с термина («защита информации от утечки: …»)
                elif all(t in head for t in term):
                    sc *= 1.3          # термин в начале фрагмента, но не первым
                boosted.append((i, sc))
            hits = sorted(boosted, key=lambda x: -x[1])
    return hits[:limit]


def search(client, question: str, limit: int = 10, collection: str = "ib_docs_dev", domains=None):
    """[(id, payload, score)] по убыванию оценки; вопрос дополнен синонимами.
    domains — только фрагменты этих областей знаний (фрагмент без метки считается «ИБ»)."""
    idx = get_index(client, collection)
    hits = rank(idx, question, limit * 5 if domains else limit)
    if domains:
        hits = [(i, s) for i, s in hits if idx.payloads[i].get("domain", "ИБ") in domains][:limit]
    return [(idx.ids[i], idx.payloads[i], s) for i, s in hits]

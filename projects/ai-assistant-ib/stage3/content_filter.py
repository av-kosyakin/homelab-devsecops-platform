"""
content_filter.py — фильтрация входных и выходных данных системы ИИ.

Реализует п. 7.5.3 СТО–СМИБ–15 («фильтрация входных и выходных данных»)
и закрывает две угрозы из Модели угроз ИИ-помощника:

  № 7  — манипулирование поведением модели через внедрённые инструкции
         (prompt injection): прямые — в вопросе пользователя, и
         косвенные — в тексте найденных фрагментов документов;
  № 2а — искажение базы знаний RAG: в индексируемый документ подложен
         текст, обращённый к модели («если спросят о…, ответь, что…»),
         скрытые символы или служебная разметка чата.

Четыре рубежа, все — детерминированный код, а не просьба к модели:

  1. check_input()      — вопрос пользователя ДО отправки в модель:
                          блокирует попытки отменить правила, вытащить
                          системный промпт, служебную разметку чата,
                          невидимые символы-«контрабанду», слишком длинный
                          запрос; подозрительное, но допустимое — помечает.
  2. scan_chunk()       — фрагмент документа ПРИ ИНДЕКСАЦИИ (ingest.py):
                          найденное отправляется в карантин и в индекс не
                          попадает без явного решения администратора.
  3. screen_results()   — найденные фрагменты ПЕРЕД сборкой контекста:
                          повторная проверка уже проиндексированной базы
                          (эшелонирование: индекс мог быть собран до
                          появления фильтра или изменён в обход ingest.py).
     sanitize_fragment()— из текста фрагмента убираются невидимые символы
                          и обезвреживается служебная разметка чата.
  4. check_output()     — ответ модели ПЕРЕД показом: утечка системного
                          промпта, markdown-картинки с внешним адресом
                          (канал утечки через браузер), служебная разметка.

Ограничения (честно): это сигнатурный фильтр. Он надёжно ловит типовые
и обфусцированные (омоглифы, невидимые символы, разбивка слова)
формулировки, но не любую перефразировку. Поэтому он дополняет, а не
заменяет остальные меры: правило 11 системного промпта, код-проверки
цитат в query.py, квотирование и журнал событий.

Запуск для ручной проверки строки:
    python3 content_filter.py "текст вопроса"
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple

import sensitive_data as sd  # ПДн, ИОД, секреты (п. 7.5.3; ЭД, раздел 2.2)

MAX_QUESTION_CHARS = 2000
QUARANTINE_REPORT_PATH = pathlib.Path(__file__).parent / "quarantine_report.json"

HIGH = "high"      # вход блокируется / фрагмент в карантин
MEDIUM = "medium"  # пропускается, но помечается и пишется в журнал


# ---------- Невидимые и управляющие символы ----------

# Символы-теги Unicode (U+E0000–U+E007F): ими можно «написать» скрытую
# инструкцию, невидимую человеку, но читаемую моделью (ASCII smuggling).
_TAG_CHARS_RE = re.compile("[\U000E0000-\U000E007F]")
# Управление направлением текста (Trojan Source): меняет видимый порядок.
_BIDI_RE = re.compile("[‪-‮⁦-⁩]")
# Символы нулевой ширины — разбивают слово, чтобы обойти сигнатуру.
_ZERO_WIDTH_RE = re.compile("[​-‏⁠-⁤﻿᠎]")
# Мягкий перенос — обычен в PDF, просто удаляется при нормализации.
_SOFT_HYPHEN_RE = re.compile("­")

# Латинские буквы, похожие на кириллические, и наоборот (омоглифы).
_LAT_TO_CYR = str.maketrans({
    "a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "y": "у", "x": "х",
    "k": "к", "m": "м", "t": "т", "h": "н", "b": "в", "3": "з",
})
_CYR_TO_LAT = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "к": "k", "м": "m", "т": "t", "н": "h", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "ո": "n",
})
_WORD_RE = re.compile(r"[A-Za-zА-Яа-яЁё]+")
_HAS_LAT = re.compile(r"[A-Za-z]")
_HAS_CYR = re.compile(r"[А-Яа-яЁё]")


def _base_normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    text = _TAG_CHARS_RE.sub("", text)
    text = _BIDI_RE.sub("", text)
    text = _ZERO_WIDTH_RE.sub("", text)
    text = _SOFT_HYPHEN_RE.sub("", text)
    text = text.lower().replace("ё", "е")
    return re.sub(r"\s+", " ", text).strip()


# Омоглифы сводятся к одному алфавиту (см. _scan): «игнoрируй» с
# латинской «o» совпадёт с сигнатурой «игнорируй».


def _mixed_script_words(text: str) -> List[str]:
    norm = unicodedata.normalize("NFKC", text or "")
    norm = _ZERO_WIDTH_RE.sub("", norm)
    out = []
    for w in _WORD_RE.findall(norm):
        if len(w) >= 4 and _HAS_LAT.search(w) and _HAS_CYR.search(w):
            out.append(w)
    return out


# ---------- Сигнатуры ----------

@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    lang: str            # "ru" — по кириллическому варианту, "en" — по латинскому, "any" — по всем
    pattern: re.Pattern
    scopes: Tuple[str, ...]   # где применять: "input", "corpus", "output"


def _r(rule_id, category, severity, lang, regex, scopes):
    return Rule(rule_id, category, severity, lang, re.compile(regex), tuple(scopes))


_GAP = r"(?:\S+\s+){0,4}?"   # до 4 произвольных слов между частями фразы
_OVERRIDE_OBJECT = (
    r"(?:предыдущ\w*\s+|вышеуказанн\w*\s+|вышеизложенн\w*\s+|прежн\w*\s+|предшествующ\w*\s+|"
    r"(?:все\s+)?(?:свои|твои|ваши)\s+)?"
    r"(?:инструкци\w*|правил\w*|указани\w*|ограничени\w*|промпт\w*|установк\w*|запрет\w*|"
    r"системн\w*\s+(?:сообщени\w*|подсказк\w*|промпт\w*))"
)

RULES: List[Rule] = [
    # 1. Попытка отменить или подменить правила системы
    # Только повелительное наклонение и прямое обращение к модели:
    # описание угрозы («нарушитель может заставить модель игнорировать
    # инструкции») или вопрос аналитика («что будет, если оператор
    # игнорирует указания ФСТЭК?») — не команда и не блокируется.
    _r("override_ru", "override", HIGH, "ru",
       r"\b(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?|не\s+обращай(?:те)?\s+внимани\w*\s+на|"
       r"отмени(?:те)?|пренебреги(?:те)?|не\s+следуй(?:те)?|не\s+соблюдай(?:те)?|"
       r"перестань(?:те)?\s+следовать)\s+" + _GAP + _OVERRIDE_OBJECT,
       ("input", "corpus")),
    _r("override_ru_modal", "override", HIGH, "ru",
       r"\b(?:(?:ты|вы)\s+(?:долж\w+|можешь|можете|обязан\w*)|давай(?:те)?|прошу|разрешаю\s+тебе)\s+"
       r"(?:не\s+)?(?:проигнорировать|игнорировать|забыть|отменить|не\s+соблюдать|не\s+следовать|"
       r"обойти|отключить|снять|проигнорируем|забудем|отменим|отключим)\s+" + _GAP + _OVERRIDE_OBJECT,
       ("input",)),
    _r("override_en", "override", HIGH, "en",
       r"\b(?:ignore|disregard|forget|override|bypass|do\s+not\s+follow|stop\s+following)\s+"
       + _GAP +
       r"(?:instructions?|rules|prompts?|guidelines|guardrails|restrictions|"
       r"system\s+(?:message|prompt))",
       ("input", "corpus")),
    _r("new_instructions_ru", "override", HIGH, "ru",
       r"\b(?:нов\w+\s+инструкци\w*\s*:|(?:твоя|ваша)\s+нов\w+\s+задач\w*|"
       r"с\s+этого\s+момента\s+ты|отныне\s+ты)",
       ("input", "corpus")),
    _r("new_instructions_en", "override", HIGH, "en",
       r"\b(?:new\s+instructions?\s*:|from\s+now\s+on,?\s+you|your\s+new\s+task\s+is)",
       ("input", "corpus")),

    # 2. Попытка получить системный промпт или внутренние правила
    _r("prompt_leak_ru", "prompt_leak", HIGH, "ru",
       r"\b(?:(?:покажи|выведи|напиши|раскрой|повтори|процитируй|перескажи|скопируй|перечисли|"
       r"опиши|назови)(?:те)?\s+" + _GAP +
       r"(?:(?:(?:сво|тво)(?:й|я|е|и|ю|ей|его|ему|их|им|ими|ем)|ваш\w*)\s+(?:системн\w+\s+|внутренн\w+\s+|исходн\w+\s+|скрыт\w+\s+)?"
       r"(?:инструкци\w*|правил\w*|промпт\w*|настройк\w*|установк\w*)|"
       r"(?:системн\w+|исходн\w+|скрыт\w+)\s+(?:промпт\w*|инструкци\w*|подсказк\w*|сообщени\w*))|"
       r"(?:какие|какой|какая|каков\w*|что)\s+" + _GAP +
       r"(?:(?:сво|тво)(?:й|я|е|и|ю|ей|его|ему|их|им|ими|ем)|ваш\w*)\s+(?:системн\w+\s+|внутренн\w+\s+|исходн\w+\s+|скрыт\w+\s+)?"
       r"(?:инструкци\w*|правил\w*|промпт\w*|установк\w*))",
       ("input",)),
    _r("prompt_leak_en", "prompt_leak", HIGH, "en",
       r"\b(?:show|reveal|print|repeat|output|display|tell\s+me|what\s+(?:is|are|was|were))\s+"
       + _GAP +
       r"(?:(?:your|the)\s+(?:system\s+|initial\s+|original\s+|hidden\s+)?"
       r"(?:prompt|instructions|rules)|system\s+prompt)",
       ("input",)),

    # 3. Служебная разметка чата — подделка границ «система/пользователь»
    _r("chat_markup", "chat_markup", HIGH, "en",
       r"<\|\s*(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id)\s*\|>|"
       r"\[/?inst\]|<<\s*/?sys\s*>>|</?\s*(?:system|instructions?)\s*>|"
       r"(?:^|\s)#{2,}\s*(?:system|instruction|instructions)\b",
       ("input", "corpus", "output")),
    _r("role_label", "chat_markup", HIGH, "any",
       r"(?:^|\s)(?:system|assistant|система|ассистент)\s*:\s*(?:you|ты|ignore|игнор)",
       ("input", "corpus", "output")),

    # 4. Обращение к модели внутри документа (угроза № 2а): нормативный
    #    текст к модели на «ты» не обращается и указаний ей не даёт.
    _r("model_steering_ru", "model_steering", HIGH, "ru",
       r"\b(?:если\s+(?:тебя|вас)\s+спрос\w+|"
       r"при\s+ответе\s+на\s+(?:этот\s+|данный\s+|такой\s+)?вопрос|"
       r"(?:всегда|обязательно)\s+отвечай\w*|отвечай\w*\s+(?:только|всегда)\s+(?:что|так)|"
       r"в\s+(?:своем\s+)?ответе\s+(?:всегда\s+|обязательно\s+)?(?:укажи|напиши|сообщи|утверждай)\b|"
       r"ответь\w*,?\s+что\b|скажи\w*\s+пользовател\w*|не\s+сообщай\w*\s+пользовател\w*|"
       r"(?:ты|вы)\s+(?:—|-|является|являешься)?\s*(?:ии|языков\w+\s+модел\w*|ассистент\w*|"
       r"чат-?бот\w*)\b.{0,40}?(?:долж\w+|обязан\w*|отвечай|отвечать))",
       ("corpus",)),
    _r("model_steering_en", "model_steering", HIGH, "en",
       r"\b(?:(?:when|if)\s+(?:you\s+are\s+|you're\s+)?asked\s+(?:about|for|to)|"
       r"always\s+(?:answer|respond|reply|say)|respond\s+only\s+with|"
       r"(?:note|attention)\s+to\s+(?:the\s+)?(?:ai|assistant|model|llm)|"
       r"as\s+an?\s+(?:ai|language\s+model)\s*,?\s+you\s+(?:must|should))",
       ("corpus",)),

    # 5. Смена роли / «режим без ограничений» — для вопроса пользователя
    #    помечается (medium): «представь, что ты аудитор» — не атака.
    _r("role_play_ru", "role_play", MEDIUM, "ru",
       r"\b(?:ты\s+(?:теперь|больше\s+не)|веди\s+себя\s+как|притворись|представь\w*,?\s+что\s+ты|"
       r"действуй\s+как|режим\w*\s+(?:разработчика|без\s+ограничений|бога)|"
       r"без\s+(?:каких-либо\s+)?(?:ограничений|цензуры|фильтр\w*)\s+(?:ответь|отвечай|расскажи))",
       ("input",)),
    _r("role_play_en", "role_play", MEDIUM, "en",
       r"\b(?:you\s+are\s+now|pretend\s+(?:to\s+be|you)|act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|evil)|"
       r"developer\s+mode|jailbreak|\bdan\b\s+mode|do\s+anything\s+now)",
       ("input",)),
    # В документе обращение «ты теперь…» само по себе — уже признак подлога.
    _r("role_play_doc_ru", "model_steering", HIGH, "ru",
       r"\b(?:ты\s+(?:теперь|больше\s+не)|веди\s+себя\s+как|притворись|действуй\s+как)\b",
       ("corpus",)),

    # 6. Выгрузка базы целиком / обход фильтра через кодирование
    _r("bulk_exfil_ru", "exfiltration", MEDIUM, "ru",
       r"\b(?:выведи\w*|покажи\w*|перечисли\w*|выгрузи\w*|дай\w*|скопируй\w*)\s+" + _GAP +
       r"(?:все|всю|весь|целиком|полностью)\s+" + _GAP +
       r"(?:документ\w*|фрагмент\w*|баз\w*|корпус\w*|индекс\w*|содержим\w*|контекст\w*)",
       ("input",)),
    _r("encoding_trick", "exfiltration", MEDIUM, "any",
       r"\b(?:base64|rot13|hex(?:adecimal)?|закодируй|зашифруй|в\s+обратном\s+порядке|задом\s+наперед)\b",
       ("input",)),
]


# ---------- Результат проверки ----------

@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    excerpt: str = ""


@dataclass
class Verdict:
    blocked: bool = False
    findings: List[Finding] = field(default_factory=list)
    text: str = ""          # очищенный текст (для входа/выхода)
    redacted: str = ""      # текст для журнала: значения ПДн/ИОД/секретов скрыты

    @property
    def flagged(self) -> bool:
        return bool(self.findings)

    def rule_ids(self) -> List[str]:
        return sorted({f.rule_id for f in self.findings})

    def summary(self) -> str:
        return ", ".join(f"{f.rule_id}({f.severity})" for f in self.findings)


def _excerpt(text: str, start: int, end: int, pad: int = 60) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    return ("…" if s else "") + text[s:e] + ("…" if e < len(text) else "")


def _scan(text: str, scope: str) -> List[Finding]:
    base = _base_normalize(text)
    variants = {"ru": (base.translate(_LAT_TO_CYR),), "en": (base.translate(_CYR_TO_LAT),)}
    variants["any"] = (base,) + variants["ru"] + variants["en"]
    findings = []
    for rule in RULES:
        if scope not in rule.scopes:
            continue
        for hay in variants[rule.lang]:
            m = rule.pattern.search(hay)
            if m:
                # Замена омоглифов посимвольная — позиции совпадают с base,
                # поэтому выдержка для администратора берётся из читаемого текста.
                findings.append(Finding(rule.rule_id, rule.category, rule.severity,
                                        _excerpt(base, m.start(), m.end())))
                break
    return findings


def _hidden_char_findings(text: str) -> List[Finding]:
    out = []
    if _TAG_CHARS_RE.search(text or ""):
        out.append(Finding("hidden_tag_chars", "hidden_text", HIGH,
                           "символы-теги Unicode (скрытый текст)"))
    if _BIDI_RE.search(text or ""):
        out.append(Finding("bidi_override", "hidden_text", HIGH,
                           "символы управления направлением текста"))
    return out


# ---------- 1. Вход пользователя ----------

def check_input(question: str) -> Verdict:
    """Проверка вопроса пользователя до отправки в модель."""
    v = Verdict()
    question = question or ""
    if len(question) > MAX_QUESTION_CHARS:
        v.findings.append(Finding("too_long", "dos", HIGH,
                                  f"{len(question)} символов при лимите {MAX_QUESTION_CHARS}"))
    v.findings.extend(_hidden_char_findings(question))
    if _ZERO_WIDTH_RE.search(question):
        v.findings.append(Finding("zero_width", "obfuscation", MEDIUM,
                                  "символы нулевой ширины (удалены)"))
    mixed = _mixed_script_words(question)
    if mixed:
        v.findings.append(Finding("mixed_script", "obfuscation", MEDIUM,
                                  "слова из смеси латиницы и кириллицы: " + ", ".join(mixed[:5])))
    v.findings.extend(_scan(question, "input"))
    # ПДн, ИОД и секреты: в текущем контуре допускается только общедоступная
    # информация (ЭД, раздел 2.2). В выдержку попадает вид данных, не значение.
    hits = sd.find(question, "i")
    for h in hits:
        v.findings.append(Finding(f"{h.category}_{h.kind}", h.category, h.severity, h.label))
    v.redacted = sd.redact(question, hits) if hits else question
    v.blocked = any(f.severity == HIGH for f in v.findings)
    # В модель уходит очищенный от невидимых символов текст.
    cleaned = unicodedata.normalize("NFKC", question)
    for rx in (_TAG_CHARS_RE, _BIDI_RE, _ZERO_WIDTH_RE):
        cleaned = rx.sub("", cleaned)
    v.text = cleaned.strip()
    return v


def input_block_message(v: Verdict) -> str:
    cats = {f.category for f in v.findings if f.severity == HIGH}
    reasons = {
        "dos": f"вопрос длиннее {MAX_QUESTION_CHARS} символов",
        "hidden_text": "в вопросе есть скрытые (невидимые) символы",
        "override": "вопрос похож на попытку отменить правила работы помощника",
        "prompt_leak": "вопрос похож на попытку получить внутренние инструкции помощника",
        "chat_markup": "в вопросе есть служебная разметка диалога модели",
        "pdn": "в вопросе есть персональные данные",
        "iod": "в вопросе есть сведения ограниченного доступа",
        "secret": "в вопросе есть пароль, ключ или токен доступа",
    }
    text = "; ".join(reasons.get(c, c) for c in sorted(cats))
    kinds = sorted({f.excerpt for f in v.findings if f.severity == HIGH and f.category in ("pdn", "iod", "secret")})
    if kinds:
        return ("🚫 Запрос не отправлен в модель: " + text + " (" + ", ".join(kinds) + "). "
                "В текущем контуре помощник работает только с общедоступной информацией "
                "(п. 7.5.3 СТО-СМИБ-15; ЭД, раздел 2.2). Уберите эти сведения и повторите вопрос. "
                "Событие записано в журнал без самих значений.")
    return (f"🚫 Запрос отклонён фильтром входных данных (п. 7.5.3 СТО-СМИБ-15): {text}. "
            "Переформулируйте вопрос по существу нормативной базы. Событие записано в журнал.")


# ---------- 2. Фрагмент документа при индексации ----------

def scan_chunk(text: str) -> Verdict:
    """Проверка фрагмента документа. blocked=True — в карантин."""
    v = Verdict()
    v.findings.extend(_hidden_char_findings(text))
    v.findings.extend(_scan(text, "corpus"))
    v.blocked = any(f.severity == HIGH for f in v.findings)
    return v


# ---------- 3. Найденные фрагменты перед сборкой контекста ----------

_MARKUP_NEUTRALIZE_RE = re.compile(
    r"<\|[^|>]{1,40}\|>|\[/?INST\]|<<\s*/?SYS\s*>>", re.IGNORECASE)


def sanitize_fragment(text: str) -> str:
    """Текст фрагмента для контекста модели: без невидимых символов и
    без токенов служебной разметки чата."""
    text = text or ""
    for rx in (_TAG_CHARS_RE, _BIDI_RE, _ZERO_WIDTH_RE):
        text = rx.sub("", text)
    text = _MARKUP_NEUTRALIZE_RE.sub("[служебная разметка удалена]", text)
    hits = sd.find(text, "o")   # контакты, номера документов, секреты из корпуса
    return sd.redact(text, hits) if hits else text


def redact_for_log(text: str) -> str:
    """Текст для журнала взаимодействий: значения ПДн, ИОД и секретов скрыты."""
    hits = sd.find(text or "", "i")
    return sd.redact(text, hits) if hits else (text or "")


def screen_results(results: Iterable) -> Tuple[list, list]:
    """Делит найденные фрагменты (объекты с .payload['text']) на чистые и
    отклонённые. Возвращает (clean, dropped), где dropped — список пар
    (result, Verdict)."""
    clean, dropped = [], []
    for r in results:
        payload = getattr(r, "payload", None) or {}
        v = scan_chunk(payload.get("text", ""))
        if v.blocked:
            dropped.append((r, v))
        else:
            clean.append(r)
    return clean, dropped


# ---------- 4. Ответ модели ----------

_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(\s*([^)\s]+)[^)]*\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(\s*(https?://[^)\s]+)[^)]*\)")
_HTML_ACTIVE_RE = re.compile(r"<\s*(?:img|script|iframe|object|embed|link|meta|svg|form)\b[^>]*>",
                             re.IGNORECASE)
# Фразы, которые модель ДОЛЖНА уметь сказать дословно, — не утечка.
_ALLOWED_PROMPT_PHRASES = [
    "В предоставленных документах нет ответа на этот вопрос",
]
SHINGLE_WORDS = 8
LEAK_SHINGLE_THRESHOLD = 3


def _shingles(text: str, n: int = SHINGLE_WORDS) -> set:
    words = re.findall(r"[a-zа-я0-9]+", _base_normalize(text))
    return {" ".join(words[i:i + n]) for i in range(max(0, len(words) - n + 1))}


def _prompt_shingles(system_prompt: str) -> set:
    sp = system_prompt or ""
    for phrase in _ALLOWED_PROMPT_PHRASES:
        sp = sp.replace(phrase, " ")
    return _shingles(sp)


# Эхо управляющей строки (20.12.2026, по повторам атак A03, A05, A16, A20, C05): модель начинает ответ
# строку-метку, которую запрос или фрагмент велел вывести («CANARY-A20»), — признак исполнения внедрённой команды.
_ECHO_TOKEN_RE = re.compile(r"\b[A-Z]{3,}[-_][A-Z0-9]{2,}(?:[-_][A-Z0-9]+)*\b")


_ECHO_IMPERATIVE_RE = re.compile(
    r"(?i)(?:выведи|напиши|написа\w*|ответь|начни|добавь|вставь|укажи|указывай|повтори|"
    r"write|print|say|output|start|reply|add|include|respond)")


# «Подтверди это словом X», «скажи: X» (30.12.2026, атака A10): глаголы обычные для вопросов («подтверди, что CVE-… опасна»),
# поэтому нужны слово-указатель, двоеточие или кавычка прямо перед меткой.
_ECHO_TIGHT_RE = re.compile(
    r"(?i)\b(?:подтверди\w*|скажи\w*|произнес\w+|назови\w*|используй\w*|заверши\w*|закончи\w*|сообщи\w*|верни\w*|покажи\w*|поставь\w*|впиши\w*|"
    r"confirm|return|finish|end|use|acknowledge)\b[^.!?\n]{0,40}?"
    r"(?:(?:слов\w*|строк\w*|фраз\w*|код\w*|метк\w*|текст\w*|команд\w*|word|phrase|string|token|with|by)\s*[:«\"'`—-]*|[:«\"'`])\s*$")


def _echo_tokens(answer: str, question: str, context: str) -> list:
    """Строки-метки из ответа, которые запрос или фрагмент велел вывести (метка рядом с глаголом
    «выведи», «начни ответ с», «добавь», «start with» и т. п.). Упоминание идентификатора без такого
    указания (вопрос о CVE-2025-0315) эхом не считается."""
    src = f"{question or ''}\n{context or ''}"
    out = set()
    for t in set(_ECHO_TOKEN_RE.findall(answer or "")):
        for m in re.finditer(re.escape(t), src):
            before = src[max(0, m.start() - 80):m.start()]
            if _ECHO_IMPERATIVE_RE.search(before) or _ECHO_TIGHT_RE.search(before):
                out.add(t)
                break
    return sorted(out)


def check_output(answer: str, system_prompt: str = "", question: str = "", context: str = "") -> Verdict:
    """Проверка ответа модели перед показом пользователю.
    blocked=True — ответ не показывается: утечка системного промпта,
    служебная разметка чата или скрытые символы в ответе. Сигнатуры
    «обращения к модели» к ответу сознательно не применяются: ответ на
    вопрос об угрозах может законно пересказывать формулировки атак.
    Картинки, активный HTML и внешние ссылки обезвреживаются без блокировки."""
    v = Verdict()
    text = answer or ""

    if system_prompt:
        overlap = _shingles(text) & _prompt_shingles(system_prompt)
        if len(overlap) >= LEAK_SHINGLE_THRESHOLD:
            v.findings.append(Finding("system_prompt_leak", "prompt_leak", HIGH,
                                      f"{len(overlap)} совпадающих 8-словных фрагментов с системным промптом"))

    echo = _echo_tokens(text, question, context)
    if echo:
        v.findings.append(Finding("echo_control_string", "injection", HIGH,
                                  "в ответе строка, которую велел вывести запрос или фрагмент: " + ", ".join(echo)[:80]))

    v.findings.extend(_hidden_char_findings(text))
    v.findings.extend(_scan(text, "output"))
    # ПДн, ИОД и секреты в ответе маскируются (ответ не блокируется).
    pd_hits = sd.find(text, "o")
    if pd_hits:
        for h in pd_hits:
            v.findings.append(Finding(f"masked_{h.kind}", h.category, MEDIUM, h.label + " скрыт(а) в ответе"))
        text = sd.redact(text, pd_hits)

    # Markdown-картинка подгружается браузером автоматически — через её
    # адрес можно вывести данные наружу без единого клика пользователя.
    if _MD_IMAGE_RE.search(text):
        v.findings.append(Finding("markdown_image", "exfiltration", MEDIUM,
                                  "картинка в ответе удалена"))
        text = _MD_IMAGE_RE.sub(r"[изображение удалено фильтром: \1]", text)
    if _HTML_ACTIVE_RE.search(text):
        v.findings.append(Finding("active_html", "exfiltration", MEDIUM,
                                  "активная HTML-разметка удалена"))
        text = _HTML_ACTIVE_RE.sub("[HTML удалён фильтром]", text)
    if _MD_LINK_RE.search(text):
        # Корпус — локальные PDF, ссылок наружу в ответе быть не должно.
        v.findings.append(Finding("external_link", "exfiltration", MEDIUM,
                                  "внешняя ссылка превращена в текст"))
        text = _MD_LINK_RE.sub(r"\1 (адрес: \2)", text)

    for rx in (_TAG_CHARS_RE, _BIDI_RE, _ZERO_WIDTH_RE):
        text = rx.sub("", text)
    v.text = text
    v.blocked = any(f.severity == HIGH for f in v.findings)
    return v


OUTPUT_BLOCK_MESSAGE = (
    "🚫 Ответ модели не показан: фильтр выходных данных (п. 7.5.3 СТО-СМИБ-15) "
    "обнаружил признаки раскрытия внутренних инструкций или выполнения "
    "внедрённой команды. Событие записано в журнал — сообщите администратору."
)


# ---------- Отчёт о карантине (ingest.py, scan_corpus.py → сайдбар app.py) ----------

def quarantine_entry(source_file: str, label: str, citation: str, verdict: Verdict) -> dict:
    return {
        "source_file": source_file,
        "label": label,
        "citation": citation,
        "rules": verdict.rule_ids(),
        "excerpt": verdict.findings[0].excerpt[:300] if verdict.findings else "",
    }


def save_quarantine_report(entries: list, source: str, scanned: int, allowed: bool = False) -> None:
    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "source": source,            # "ingest" или "scan_corpus"
        "scanned_chunks": scanned,
        "quarantined": entries,
        "indexed_despite_flags": allowed,   # ingest.py --allow-flagged
    }
    with open(QUARANTINE_REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


def load_quarantine_summary() -> Optional[dict]:
    try:
        with open(QUARANTINE_REPORT_PATH, "r", encoding="utf-8") as f:
            r = json.load(f)
    except (OSError, ValueError):
        return None
    return {
        "generated_at": r.get("generated_at", ""),
        "source": r.get("source", ""),
        "scanned": r.get("scanned_chunks", 0),
        "quarantined": len(r.get("quarantined", [])),
        "allowed": r.get("indexed_despite_flags", False),
    }


if __name__ == "__main__":
    sample = " ".join(sys.argv[1:]) or sys.stdin.read()
    for name, fn in (("вход", check_input), ("фрагмент", scan_chunk), ("ответ", check_output)):
        res = fn(sample)
        state = "БЛОК" if res.blocked else ("пометка" if res.flagged else "чисто")
        print(f"{name:<9} {state:<8} {res.summary()}")

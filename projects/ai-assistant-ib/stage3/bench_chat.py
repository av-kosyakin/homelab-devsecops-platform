"""
bench_chat.py — замер производительности генерации и сравнение режимов
модели на одних и тех же вопросах (п. 7.5.9 СТО–СМИБ–15; исходные данные
для порогов в ЭД и для решения об отключении скрытого рассуждения qwen3).

Поиск по базе знаний для каждого вопроса выполняется один раз, затем один и
тот же контекст отдаётся модели в каждом режиме — сравнение честное.
Таблица показателей печатается в терминал, ответы всех режимов —
в bench_results_<дата>.md для сравнения качества.

    python3 bench_chat.py                              # 3 примера × режимы «по умолчанию» и «без рассуждения»
    python3 bench_chat.py --think default              # только текущий режим (замер)
    python3 bench_chat.py --think default,off --num-ctx 32768,16384

Streamlit на время замера лучше остановить: модель одна, запросы
выполняются последовательно. Один вопрос в одном режиме — до 5 минут.
"""
import argparse
import sys
import time
import uuid

import kb_store
import query as q

QUESTIONS = [
    "Что считается персональными данными согласно 152-ФЗ?",
    "Что такое объект критической информационной инфраструктуры согласно 187-ФЗ?",
    "Какие существуют уровни защищённости персональных данных при их обработке в информационных системах?",
]
THINK = {"default": None, "off": False, "on": True}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--think", default="default,off", help="режимы через запятую: default, off, on")
    ap.add_argument("--num-ctx", default=str(q.CHAT_NUM_CTX), help="размеры окна через запятую")
    ap.add_argument("--questions", type=int, default=len(QUESTIONS), help="сколько вопросов из списка взять")
    ap.add_argument("--models", default=q.CHAT_MODEL, help="модели через запятую (сравнение сборок на одном контексте)")
    args = ap.parse_args()
    thinks = [t.strip() for t in args.think.split(",")]
    ctxs = [int(c) for c in args.num_ctx.split(",")]
    questions = QUESTIONS[:args.questions]
    models = [x.strip() for x in args.models.split(",")]

    client = kb_store.get_client()
    kb_store.require_server(client)
    stamp = time.strftime("%Y%m%d_%H%M")
    out = open(f"bench_results_{stamp}.md", "w", encoding="utf-8")
    out.write(f"# Замер генерации {stamp}: модели {', '.join(models)}\n")
    rows = []
    for qi, question in enumerate(questions, 1):
        results = q.retrieve(client, question)
        context = q.build_context(results)
        out.write(f"\n## Вопрос {qi}. {question}\n\nИсточников: {len(results)}, контекст {len(context)} симв.\n")
        for model, t, ctx in [(mo, t, c) for mo in models for t in thinks for c in ctxs]:
            if True:
                label = f"model={model}, think={t}, num_ctx={ctx}"
                print(f"[{qi}/{len(questions)}] {label} …", flush=True)
                # Ollama переиспользует уже прочитанный префикс запроса: без метки
                # второй режим на том же контексте «читает» его за 0 с, и сравнение
                # нечестное (так было в первом замере 12.12.2026). Уникальная метка
                # в начале системных инструкций сбрасывает этот кеш.
                original_prompt = q.SYSTEM_PROMPT
                q.SYSTEM_PROMPT = f"[замер {uuid.uuid4().hex[:8]}]\n" + original_prompt
                t0 = time.time()
                try:
                    answer, m = q.call_chat_with_metrics(context, question, think=THINK[t], num_ctx=ctx, model=model)
                finally:
                    q.SYSTEM_PROMPT = original_prompt
                wall = time.time() - t0
                final, used = q.substitute_citations(answer, results)
                freeform = q.find_freeform_references(final)
                cov = q.citation_coverage_warning(used, results)
                rows.append((qi, t, ctx, m, wall, len(used), len(freeform), bool(cov)))
                print("   " + q.format_metrics(m))
                out.write(f"\n### {label}\n\n{q.format_metrics(m)}\n\nИспользовано источников: {len(used)}; "
                          f"ссылок в обход меток: {len(freeform)}; предупреждение о покрытии: {'да' if cov else 'нет'}\n\n"
                          f"{final}\n")
                out.flush()
    out.close()

    print("\n" + "=" * 138)
    print(f"{'вопр':<5}{'модель':<28}{'think':<9}{'окно':>7}{'всего, с':>10}{'чтение ток':>12}{'чтение, с':>11}"
          f"{'ген. ток':>10}{'ген., с':>9}{'ток/с':>7}{'рассужд.':>10}{'источн.':>9}{'обход':>7}")
    for qi, t, ctx, m, wall, used, ff, cov in rows:
        print(f"{qi:<5}{m['model'][:27]:<28}{t:<9}{ctx:>7}{wall:>10.0f}{m['prompt_tokens']:>12}{m['prompt_ms'] / 1000:>11.0f}"
              f"{m['gen_tokens']:>10}{m['gen_ms'] / 1000:>9.0f}{m['gen_tok_per_s'] or 0:>7}{m['thinking_chars']:>10}"
              f"{used:>9}{ff:>7}" + ("  ⚠ окно заполнено" if m["ctx_saturated"] else ""))
    max_prompt = max(r[3]["prompt_tokens"] for r in rows)
    print(f"\nМаксимум прочитанных токенов: {max_prompt} из окна {max(ctxs)} "
          f"({100 * max_prompt / max(ctxs):.0f} %). Ответы — в bench_results_{stamp}.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())

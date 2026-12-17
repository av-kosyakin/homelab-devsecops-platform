"""
backup_kb.py — резервное копирование и восстановление базы знаний на
заданную дату снимками Qdrant (п. 7.2.9 СТО–СМИБ–15).

Снимки лежат в qdrant/snapshots (каталог смонтирован в контейнер). Для
каждого снимка в qdrant/snapshots_manifest.json фиксируются дата,
отпечаток индекса и причина — после восстановления отпечаток сверяется,
и при совпадении регистрируется как новый эталон.

    python3 backup_kb.py create --reason "перед обновлением 117 приказа"
    python3 backup_kb.py list
    python3 backup_kb.py restore <имя снимка>
"""
import argparse
import getpass
import json
import pathlib
import sys
import time

import kb_store
import quota

MANIFEST = pathlib.Path(__file__).parent / "qdrant" / "snapshots_manifest.json"


def _load() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {"snapshots": {}}


def _save(m: dict) -> None:
    MANIFEST.parent.mkdir(exist_ok=True)
    MANIFEST.write_text(json.dumps(m, ensure_ascii=False, indent=2), encoding="utf-8")


def create(client, reason: str, who: str) -> str:
    fp = kb_store.index_fingerprint(client)
    snap = client.create_snapshot(collection_name=kb_store.COLLECTION, wait=True)
    m = _load()
    m["snapshots"][snap.name] = {"created_at": time.strftime("%Y-%m-%d %H:%M:%S"), "by": who,
                                 "reason": reason, "points": fp["points"], "sha256": fp["sha256"],
                                 "size": getattr(snap, "size", None)}
    _save(m)
    quota.log_event("kb_snapshot_created", who, snapshot=snap.name, reason=reason, points=fp["points"])
    return snap.name


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("--reason", required=True)
    sub.add_parser("list")
    r = sub.add_parser("restore"); r.add_argument("name")
    args = ap.parse_args()
    who = getpass.getuser()
    client = kb_store.get_client()
    kb_store.require_server(client)

    if args.cmd == "create":
        name = create(client, args.reason, who)
        print(f"✓ снимок {name} создан")
        return 0

    if args.cmd == "list":
        m = _load()["snapshots"]
        on_server = {s.name for s in client.list_snapshots(kb_store.COLLECTION)}
        if not m:
            print("Снимков нет.")
        for name, info in sorted(m.items(), key=lambda kv: kv[1]["created_at"]):
            mark = "" if name in on_server else "  (файла снимка нет на сервере!)"
            print(f"  {info['created_at']}  {name}  {info['points']} точек  {info['reason']}{mark}")
        return 0

    info = _load()["snapshots"].get(args.name)
    if info is None:
        print("Снимок не найден в журнале снимков (backup_kb.py list).")
        return 1
    client.recover_snapshot(collection_name=kb_store.COLLECTION,
                            location=f"file:///qdrant/snapshots/{kb_store.COLLECTION}/{args.name}", wait=True)
    fp = kb_store.index_fingerprint(client)
    if fp["sha256"] != info["sha256"]:
        quota.log_event("kb_restore_mismatch", who, snapshot=args.name)
        print("🚫 После восстановления отпечаток индекса не совпал с записанным при создании снимка. "
              "Эталон не обновлён — приложение будет заблокировано контролем целостности.")
        return 2
    kb_store.register_index(fp, f"восстановление из снимка {args.name} от {info['created_at']}", who)
    quota.log_event("kb_restored", who, snapshot=args.name, points=fp["points"])
    print(f"✓ база знаний восстановлена на {info['created_at']}, отпечаток совпал, эталон обновлён")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Load a central database export (db/central.json from a central backup bundle).

Run inside the central-api container on a NEW, empty central server:

    docker compose exec -T central-api python restore_backup.py < central.json

It refuses to touch a database that already holds rows unless --force is
given, in which case every table is emptied first. Nothing is written if any
part of the load fails (single transaction).
"""

import argparse
import json
import os
import sys
from datetime import datetime

# The API module starts background threads on import; a one-shot tool must not
# deliver queue items or write backups.
os.environ["BF_CENTRAL_NO_WORKERS"] = "1"

from sqlalchemy import DateTime, Integer, func, select, text  # noqa: E402

from app import app, db  # noqa: E402


def _decode(column, value):
    if value is not None and isinstance(column.type, DateTime) and isinstance(value, str):
        return datetime.fromisoformat(value)
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", default="-", help="path to central.json (default: stdin)")
    parser.add_argument("--force", action="store_true",
                        help="DELETE all existing rows first (use only on a server you intend to overwrite)")
    args = parser.parse_args()

    raw = sys.stdin.read() if args.input == "-" else open(args.input).read()
    try:
        export = json.loads(raw)
        tables = export["tables"]
        assert export.get("format") == 1 and isinstance(tables, dict)
    except Exception:
        print("ERROR: input is not a bf-central database export (format 1).", file=sys.stderr)
        return 2

    with app.app_context():
        db.create_all()
        known = {t.name: t for t in db.metadata.sorted_tables}
        for name in tables:
            if name not in known:
                print(f"WARNING: table '{name}' in the backup is unknown to this version; skipped.", file=sys.stderr)

        with db.engine.begin() as conn:
            existing = {n: conn.execute(select(func.count()).select_from(t)).scalar() for n, t in known.items()}
            if any(existing.values()):
                if not args.force:
                    print("ERROR: this database is not empty: "
                          + ", ".join(f"{n}={c}" for n, c in existing.items() if c)
                          + ".\nNothing was changed. Re-run with --force only if these rows should be destroyed.",
                          file=sys.stderr)
                    return 3
                for table in reversed(db.metadata.sorted_tables):
                    conn.execute(table.delete())

            for table in db.metadata.sorted_tables:
                rows = tables.get(table.name) or []
                cols = {c.name: c for c in table.columns}
                dropped = sorted({k for r in rows for k in r} - set(cols))
                if dropped:
                    print(f"WARNING: {table.name}: columns not in this version were dropped: {dropped}", file=sys.stderr)
                clean = [{k: _decode(cols[k], v) for k, v in r.items() if k in cols} for r in rows]
                if clean:
                    conn.execute(table.insert(), clean)
                # Continue numbering after the restored ids.
                for col in table.primary_key.columns:
                    if isinstance(col.type, Integer):
                        conn.execute(text(
                            f"SELECT setval(pg_get_serial_sequence('{table.name}', '{col.name}'), "
                            f"COALESCE((SELECT MAX({col.name}) FROM {table.name}), 1), "
                            f"(SELECT COUNT(*) > 0 FROM {table.name}))"
                        ))
                print(f"restored {len(clean):6d} rows into {table.name}")

    print("Restore complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

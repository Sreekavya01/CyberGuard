"""Backfill missing alerts for existing URLhaus threat documents.

Safe usage:
    backend\\.venv\\Scripts\\python.exe backend\\scripts\\backfill_urlhaus_alerts.py

The default is a read-only dry run. Pass --apply only after reviewing the
reported count. The script never modifies threat documents.
"""

import argparse
import sys
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.integrations.urlhaus import URLhausThreatStore


def main():
    parser = argparse.ArgumentParser(description="Backfill missing URLhaus alert documents.")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create missing alerts. Without this flag, perform a read-only dry run.",
    )
    args = parser.parse_args()
    result = URLhausThreatStore().backfill_missing_alerts(dry_run=not args.apply)
    mode = "APPLY" if args.apply else "DRY-RUN"
    print(
        f"{mode}: candidates={result['candidates']} "
        f"missing_alerts={result['missing_alerts']} created={result['created']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

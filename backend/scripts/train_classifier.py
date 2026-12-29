import argparse
import json
import sys
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_ROOT))

from app.classification.dataset import DatasetValidationError
from app.classification.training import train_classifier
from app.config import settings


def main():
    parser = argparse.ArgumentParser(description="Train the CyberGuard TF-IDF + SVM threat classifier.")
    parser.add_argument("csv_path", type=Path, help="Path to a real CSV dataset.")
    parser.add_argument("--text-column", default="text")
    parser.add_argument("--category-column", default="category")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--random-state", type=int, default=42)
    parser.add_argument("--output", type=Path, default=settings.model_artifact_file())
    parser.add_argument(
        "--allow-partial-categories",
        action="store_true",
        help="Opt out of the four-category project validation for a separate experiment.",
    )
    args = parser.parse_args()

    try:
        result = train_classifier(
            csv_path=args.csv_path,
            artifact_path=args.output,
            text_column=args.text_column,
            category_column=args.category_column,
            test_size=args.test_size,
            random_state=args.random_state,
            require_all_categories=not args.allow_partial_categories,
        )
    except (DatasetValidationError, FileNotFoundError, ValueError) as error:
        print(f"Training could not start: {error}", file=sys.stderr)
        return 2

    print(json.dumps({"artifact_path": result.artifact_path, "dataset": result.dataset_report, "metrics": result.metrics}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Decode Render's Base64-encoded gzip dataset secret before the app starts."""

import base64
import binascii
import gzip
import os
from pathlib import Path
import tempfile


DEFAULT_SECRET_FILE = Path("/etc/secrets/threat_text_master.csv.gz.b64")
DEFAULT_OUTPUT_FILE = Path("/tmp/threat_text_master.csv")


def extract_dataset(secret_path=None, output_path=None):
    secret_file = Path(secret_path or os.getenv("APPROVED_DATASET_SECRET_FILE", DEFAULT_SECRET_FILE))
    output_file = Path(output_path or os.getenv("APPROVED_TRAINING_DATASET_PATH", DEFAULT_OUTPUT_FILE))
    if not secret_file.is_file():
        raise FileNotFoundError(f"Approved training dataset secret file was not found: {secret_file}")

    encoded = b"".join(secret_file.read_bytes().split())
    try:
        compressed = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError("Approved training dataset secret is not valid Base64.") from error
    try:
        csv_bytes = gzip.decompress(compressed)
    except (OSError, EOFError) as error:
        raise ValueError("Approved training dataset secret is not valid gzip data.") from error
    if not csv_bytes:
        raise ValueError("Approved training dataset extraction produced an empty file.")

    output_file.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=output_file.parent,
            prefix=f".{output_file.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(csv_bytes)
        os.replace(temporary_path, output_file)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
    return output_file


if __name__ == "__main__":
    extract_dataset()

import base64
import gzip
from pathlib import Path
import unittest

from scripts.extract_approved_dataset import extract_dataset


class RuntimeDatasetTests(unittest.TestCase):
    secret_file = Path.cwd() / ".runtime_dataset_test.csv.gz.b64"
    output_file = Path.cwd() / ".runtime_dataset_test.csv"

    def setUp(self):
        self.secret_file.unlink(missing_ok=True)
        self.output_file.unlink(missing_ok=True)
        self.addCleanup(self.secret_file.unlink, missing_ok=True)
        self.addCleanup(self.output_file.unlink, missing_ok=True)

    def test_decodes_base64_gzip_and_extracts_csv(self):
        csv_bytes = b"record_id,text,category\n1,example,Spam\n"
        self.secret_file.write_bytes(base64.b64encode(gzip.compress(csv_bytes)))

        result = extract_dataset(self.secret_file, self.output_file)

        self.assertEqual(result, self.output_file)
        self.assertEqual(self.output_file.read_bytes(), csv_bytes)

    def test_missing_secret_file_has_clear_error(self):
        missing_file = Path.cwd() / ".missing_runtime_dataset.csv.gz.b64"
        missing_file.unlink(missing_ok=True)
        with self.assertRaisesRegex(FileNotFoundError, "secret file was not found"):
            extract_dataset(missing_file, self.output_file)
        self.assertFalse(self.output_file.exists())

    def test_procfile_extracts_before_starting_gunicorn_and_sets_path(self):
        procfile = Path(__file__).resolve().parents[1] / "Procfile"
        command = procfile.read_text(encoding="utf-8").strip()

        self.assertIn("python scripts/extract_approved_dataset.py &&", command)
        self.assertIn("APPROVED_TRAINING_DATASET_PATH=/tmp/threat_text_master.csv gunicorn", command)
        self.assertLess(command.index("extract_approved_dataset.py"), command.index("gunicorn"))

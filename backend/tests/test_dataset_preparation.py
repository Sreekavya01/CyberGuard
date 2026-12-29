import csv
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
PREPARED = ROOT / "data" / "prepared"


class PreparedDatasetTests(unittest.TestCase):
    def test_approved_category_counts_and_provenance(self):
        rows = list(csv.DictReader((PREPARED / "threat_text_master.csv").open(encoding="utf-8", newline="")))
        approved = [row for row in rows if row["review_status"] == "approved"]
        counts = {category: sum(row["category"] == category for row in approved) for category in ("Phishing", "Spam", "Malware", "Ransomware")}
        self.assertEqual(counts, {"Phishing": 1279, "Spam": 642, "Malware": 53, "Ransomware": 0})
        for row in approved:
            self.assertTrue(row["text"].strip())
            self.assertTrue(row["source"])
            self.assertTrue(row["source_record_id"])
            self.assertTrue(row["licence"])
            self.assertTrue(row["content_hash"])

    def test_ransomware_research_records_are_not_in_training_dataset(self):
        rows = list(csv.DictReader((PREPARED / "threat_text_master.csv").open(encoding="utf-8", newline="")))
        training_rows = [row for row in rows if row["review_status"] == "approved"]
        research_rows = list(csv.DictReader((PREPARED / "ransomware_research_supplement.csv").open(encoding="utf-8", newline="")))
        self.assertEqual(sum(row["category"] == "Ransomware" for row in training_rows), 0)
        self.assertEqual(len(research_rows), 30)
        self.assertTrue(all(row["review_status"] == "research_only" for row in research_rows))

    def test_quality_report_keeps_unified_training_gated(self):
        report = json.loads((PREPARED / "dataset_quality_report.json").read_text(encoding="utf-8"))
        self.assertFalse(report["ready_for_training"])
        self.assertFalse(report["training_started"])
        self.assertEqual(report["category_counts"]["Ransomware"], 0)


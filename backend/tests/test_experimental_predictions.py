import unittest
from pathlib import Path

from app.experimental_classification import ExperimentalClassificationService
from app.experimental_malware import ExperimentalMalwareService


BACKEND_ROOT = Path(__file__).resolve().parents[1]
PHISHING_SPAM_ARTIFACT = BACKEND_ROOT / "artifacts" / "experimental_phishing_spam_linear_svc.joblib"
MALWARE_ARTIFACT = BACKEND_ROOT / "artifacts" / "experimental_malware_detector.joblib"


@unittest.skipUnless(PHISHING_SPAM_ARTIFACT.is_file() and MALWARE_ARTIFACT.is_file(), "trained experimental artifacts are not available")
class TrainedArtifactPredictionTests(unittest.TestCase):
    def test_phishing_and_spam_use_existing_binary_artifact(self):
        service = ExperimentalClassificationService(PHISHING_SPAM_ARTIFACT)
        self.assertEqual(service.classify("Your account has been suspended. Verify your password immediately using the secure link below.")["category"], "Phishing")
        self.assertEqual(service.classify("Congratulations! You have won a limited-time reward. Reply YES to claim your prize today.")["category"], "Spam")

    def test_normal_greeting_abstains_from_phishing_spam(self):
        service = ExperimentalClassificationService(PHISHING_SPAM_ARTIFACT)
        result = service.classify("Hello, how are you? Have a nice day.")
        self.assertEqual(result["category"], "Unknown/Abstain")
        self.assertTrue(result["abstained"])

    def test_malware_detector_is_separate_and_normal_text_abstains(self):
        service = ExperimentalMalwareService(MALWARE_ARTIFACT)
        self.assertEqual(service.classify("A Windows loader downloads and executes malicious payloads on infected hosts.")["category"], "Malware")
        self.assertEqual(service.classify("Hello, hope you are doing well today.")["category"], "Unknown/Abstain")


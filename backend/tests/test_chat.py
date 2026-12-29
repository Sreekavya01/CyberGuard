import unittest
import logging
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app import create_app
from app.chat import ChatConfigurationError, GeminiChatService


class FakeModels:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.response


class FakeClient:
    def __init__(self, models):
        self.models = models
        self.close_calls = 0

    def close(self):
        self.close_calls += 1


class ChatTests(unittest.TestCase):
    def test_endpoint_requires_firebase_authentication(self):
        response = create_app().test_client().post("/api/chat", json={"message": "What is phishing?"})
        self.assertEqual(response.status_code, 401)

    def test_endpoint_rejects_empty_and_malformed_requests(self):
        with patch("app.routes.chat.verify_request_token", return_value={"uid": "test-user"}):
            client = create_app().test_client()
            self.assertEqual(client.post("/api/chat", json={}).status_code, 400)
            self.assertEqual(client.post("/api/chat", json={"message": "ok", "history": "bad"}).status_code, 400)
            self.assertEqual(client.post("/api/chat", json={"message": "ok", "history": [{"role": "system", "content": "x"}]}).status_code, 400)

    def test_service_uses_configured_model_system_instruction_and_history(self):
        models = FakeModels(SimpleNamespace(text="Phishing is a social-engineering technique."))
        client = FakeClient(models)
        with patch("app.chat.settings.GEMINI_API_KEY", "test-key"), patch(
            "app.chat.settings.GEMINI_MODEL", "gemini-test-flash"
        ):
            result = GeminiChatService(client_factory=lambda: client).generate(
                [{"role": "user", "content": "I received an urgent email."}, {"role": "assistant", "content": "Check the sender."}],
                "What should I do next?",
            )
        self.assertEqual(result["model"], "gemini-test-flash")
        call = models.calls[0]
        self.assertEqual(call["model"], "gemini-test-flash")
        self.assertIn("Cybersecurity Intelligence Assistant", call["config"].system_instruction)
        self.assertEqual([item.role for item in call["contents"]], ["user", "model", "user"])
        self.assertEqual(client.close_calls, 1)

    def test_sequential_requests_create_and_close_distinct_clients(self):
        clients = []

        def client_factory():
            client = FakeClient(FakeModels(SimpleNamespace(text="safe response")))
            clients.append(client)
            return client

        with patch("app.chat.settings.GEMINI_API_KEY", "secret-test-key"):
            service = GeminiChatService(client_factory=client_factory)
            self.assertEqual(service.generate([], "first")["reply"], "safe response")
            self.assertEqual(service.generate([], "second")["reply"], "safe response")

        self.assertEqual(len(clients), 2)
        self.assertEqual([client.close_calls for client in clients], [1, 1])

    def test_cleanup_failure_does_not_break_successful_response_or_log_key(self):
        class CleanupFailingClient(FakeClient):
            def close(self):
                self.close_calls += 1
                raise RuntimeError("cleanup failed for secret-test-key")

        client = CleanupFailingClient(FakeModels(SimpleNamespace(text="still safe")))
        with patch("app.chat.settings.GEMINI_API_KEY", "secret-test-key"), self.assertLogs(
            "app.chat", level=logging.WARNING
        ) as logs:
            result = GeminiChatService(client_factory=lambda: client).generate([], "hello")
        self.assertEqual(result["reply"], "still safe")
        self.assertNotIn("secret-test-key", "\n".join(logs.output))

    def test_endpoint_returns_mocked_gemini_response_without_firestore(self):
        service = Mock()
        service.generate.return_value = {"reply": "Use MFA and report the message.", "model": "gemini-test-flash"}
        with patch("app.routes.chat.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.routes.chat.GeminiChatService", return_value=service
        ):
            response = create_app().test_client().post(
                "/api/chat",
                headers={"Authorization": "Bearer test-token"},
                json={"message": "How do I prevent phishing?", "history": []},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["reply"], "Use MFA and report the message.")
        service.generate.assert_called_once_with([], "How do I prevent phishing?")

    def test_missing_gemini_key_is_reported_as_not_configured(self):
        with patch("app.routes.chat.verify_request_token", return_value={"uid": "test-user"}), patch(
            "app.chat.settings.GEMINI_API_KEY", ""
        ):
            response = create_app().test_client().post(
                "/api/chat", headers={"Authorization": "Bearer test-token"}, json={"message": "What is malware?"}
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["chat_status"], "not_configured")

    def test_provider_error_logs_status_and_safe_message_without_api_key(self):
        api_key = "secret-test-key"
        error = RuntimeError(f"provider rejected key {api_key}: model unavailable")
        models = FakeModels(error=error)
        client = FakeClient(models)
        with patch("app.chat.settings.GEMINI_API_KEY", api_key), self.assertLogs(
            "app.chat", level=logging.WARNING
        ) as logs:
            with self.assertRaisesRegex(Exception, "temporarily unavailable"):
                GeminiChatService(client_factory=lambda: client).generate([], "hello")
        self.assertIn("provider_message=provider rejected key [REDACTED]: model unavailable", logs.output[0])
        self.assertNotIn(api_key, logs.output[0])

    def test_provider_rate_limit_status_is_returned_as_rate_limited(self):
        error = RuntimeError("quota exceeded")
        error.status_code = 429
        models = FakeModels(error=error)
        with patch("app.chat.settings.GEMINI_API_KEY", "secret-test-key"):
            with self.assertRaisesRegex(Exception, "rate limit reached"):
                GeminiChatService(client_factory=lambda: FakeClient(models)).generate([], "hello")


if __name__ == "__main__":
    unittest.main()

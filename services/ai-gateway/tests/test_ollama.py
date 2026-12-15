import json
import unittest

import httpx

from sentinel_ai_gateway import (
    ChatMessage,
    InferenceQueue,
    MockProvider,
    OllamaProvider,
    ProviderError,
    build_provider,
    load_config,
    mock_embedding,
)


def provider(handler, **kwargs):
    return OllamaProvider(
        "http://ollama:11434", transport=httpx.MockTransport(handler), **kwargs
    )


class OllamaAdapterTests(unittest.TestCase):
    def test_status_lists_models_and_gpu_share(self):
        def handler(request):
            return httpx.Response(
                200,
                json={
                    "/api/version": {"version": "0.40.21"},
                    "/api/tags": {
                        "models": [
                            {
                                "name": "qwen3:4b",
                                "size": 2_500_000_000,
                                "details": {
                                    "family": "qwen3",
                                    "parameter_size": "4.0B",
                                    "quantization_level": "Q4_K_M",
                                },
                            },
                            {"name": "../escape"},
                        ]
                    },
                    "/api/ps": {
                        "models": [{"name": "qwen3:4b", "size": 100, "size_vram": 25}]
                    },
                }[request.url.path],
            )

        status = provider(handler).status()
        self.assertTrue(status.reachable)
        self.assertEqual(status.version, "0.40.21")
        self.assertEqual([m.name for m in status.models], ["qwen3:4b"])
        self.assertEqual(status.models[0].quantization, "Q4_K_M")
        self.assertEqual(status.loaded[0].gpu_share, 0.25)

    def test_unreachable_server_reports_status_instead_of_raising(self):
        def handler(request):
            raise httpx.ConnectError("refused", request=request)

        status = provider(handler).status()
        self.assertFalse(status.reachable)
        self.assertEqual(status.error, "unreachable")

    def test_chat_disables_thinking_bounds_output_and_sends_token(self):
        seen = {}

        def handler(request):
            seen["auth"] = request.headers.get("authorization")
            seen["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "message": {"role": "assistant", "content": "ok"},
                    "prompt_eval_count": 12,
                    "eval_count": 3,
                },
            )

        result = provider(handler, token="local-test-token").chat(
            "qwen3:4b",
            [ChatMessage("user", "hi")],
            schema={"type": "object"},
            max_tokens=64,
            context_tokens=4096,
        )
        self.assertEqual(result.text, "ok")
        self.assertEqual((result.prompt_tokens, result.completion_tokens), (12, 3))
        self.assertEqual(seen["auth"], "Bearer local-test-token")
        body = seen["body"]
        self.assertFalse(body["stream"])
        self.assertFalse(body["think"])
        self.assertEqual(body["format"], {"type": "object"})
        self.assertEqual(body["options"]["num_predict"], 64)
        self.assertEqual(body["options"]["num_ctx"], 4096)

    def test_timeout_and_missing_model_map_to_safe_codes(self):
        def timeout(request):
            raise httpx.ReadTimeout("slow", request=request)

        with self.assertRaises(ProviderError) as caught:
            provider(timeout).embed("bge-m3", ["a"])
        self.assertEqual(caught.exception.code, "timeout")

        with self.assertRaises(ProviderError) as caught:
            provider(lambda r: httpx.Response(404, json={})).chat(
                "absent:1b", [ChatMessage("user", "x")]
            )
        self.assertEqual(caught.exception.code, "model_missing")

    def test_embed_rejects_count_mismatch(self):
        handler = lambda r: httpx.Response(200, json={"embeddings": [[0.1]]})  # noqa: E731
        with self.assertRaises(ProviderError) as caught:
            provider(handler).embed("bge-m3", ["a", "b"])
        self.assertEqual(caught.exception.code, "bad_response")

    def test_rejects_unsafe_urls_and_model_names(self):
        for url in (
            "file:///etc/passwd",
            "http://user:pw@ollama:11434",
            "ollama:11434",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                OllamaProvider(url)
        never = lambda r: self.fail("must not send")  # noqa: E731
        with self.assertRaises(ProviderError):
            provider(never).chat("../../etc", [ChatMessage("user", "x")])

    def test_does_not_follow_redirects(self):
        handler = lambda r: httpx.Response(  # noqa: E731
            302, headers={"location": "http://elsewhere/"}
        )
        self.assertFalse(provider(handler).status().reachable)


class ConfigTests(unittest.TestCase):
    def test_disabled_by_default_and_external_is_refused(self):
        self.assertIsNone(build_provider(load_config({})))
        self.assertEqual(load_config({"AI_PROVIDER": "external"}).provider, "disabled")
        self.assertIsInstance(
            build_provider(load_config({"AI_PROVIDER": "mock"})), MockProvider
        )

    def test_limits_are_clamped_and_bad_model_names_ignored(self):
        config = load_config(
            {
                "AI_TIMEOUT_SECONDS": "100000",
                "AI_MAX_CONCURRENT": "0",
                "AI_CHAT_MODEL": "bad model; rm",
            }
        )
        self.assertEqual(config.timeout_seconds, 600)
        self.assertEqual(config.max_concurrent, 1)
        self.assertEqual(config.chat_model, "qwen3:4b")


class QueueAndMockTests(unittest.TestCase):
    def test_queue_rejects_when_full(self):
        queue = InferenceQueue(max_concurrent=1, wait_seconds=0.01)
        with queue:
            with self.assertRaises(ProviderError) as caught, queue:
                pass
            self.assertEqual(caught.exception.code, "busy")
        with queue:
            pass

    def test_mock_embeddings_are_deterministic_and_similar_for_shared_words(self):
        a = mock_embedding("firewall rule review")
        self.assertEqual(a, mock_embedding("firewall rule review"))
        similar = sum(x * y for x, y in zip(a, mock_embedding("firewall rule")))
        other = sum(x * y for x, y in zip(a, mock_embedding("kitchen recipe")))
        self.assertGreater(similar, other)

    def test_mock_chat_cites_offered_sources_without_echoing_input(self):
        result = MockProvider().chat(
            "mock-chat", [ChatMessage("user", "secret question [S1] [S3]")]
        )
        self.assertIn("[S1]", result.text)
        self.assertNotIn("secret", result.text)

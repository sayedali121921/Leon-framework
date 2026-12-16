import io
import json
import hashlib
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError
from unittest.mock import patch

from framework.adapters import LlamaServerBackend, ModelBackendError
from framework.agents import create_role_agent
from framework.orchestrator.grammar import schema_to_gbnf


class LlamaGrammarTests(unittest.TestCase):
    def test_llama_server_error_preserves_bounded_server_message_without_request(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend(
                "http://127.0.0.1:8080", "small-local", directory,
                model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest(),
            )
            error = HTTPError(
                "http://127.0.0.1:8080/v1/chat/completions", 500, "Internal Server Error", {},
                io.BytesIO(b'{"error":{"message":"decode failed: ErrorOutOfDeviceMemory"}}'),
            )
            with patch("framework.adapters.model_adapter.urlopen", side_effect=error):
                with self.assertRaisesRegex(ModelBackendError, "ErrorOutOfDeviceMemory") as raised:
                    backend.generate("private prompt must not appear", "private system prompt")
        self.assertNotIn("private prompt", str(raised.exception))

    def test_schema_generates_rules_for_required_properties_and_enum_values(self):
        schema = {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "enum": ["parse_log", "parse_nmap"]},
                "arguments": {"type": "string"},
            },
            "required": ["tool", "arguments"],
            "additionalProperties": False,
        }
        grammar = schema_to_gbnf(schema)
        self.assertIn('"tool" ws ":" ws ("parse_log" | "parse_nmap")', grammar)
        self.assertIn('"arguments" ws ":" ws', grammar)
        with self.assertRaisesRegex(ValueError, "require every declared property"):
            schema_to_gbnf({"type": "object", "properties": {"x": {"type": "string"}}, "required": []})
        confidence_grammar = schema_to_gbnf({
            "type": "object", "properties": {"confidence": {"type": "number", "minimum": 0, "maximum": 1}},
            "required": ["confidence"], "additionalProperties": False,
        })
        self.assertIn('"0"', confidence_grammar)
        self.assertIn('"1"', confidence_grammar)

    def test_max_items_one_generates_grammar_for_zero_or_one_array_item(self):
        grammar = schema_to_gbnf({
            "type": "array", "items": {"type": "string"}, "maxItems": 1,
        })

        self.assertIn('"[" ws (', grammar)
        self.assertIn(')? ws "]"', grammar)
        self.assertNotIn('ws "," ws', grammar)

    def test_llama_server_receives_generated_grammar_and_schema_valid_json(self):
        schema = {
            "type": "object", "properties": {"response": {"type": "string"}},
            "required": ["response"], "additionalProperties": False,
        }
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "small-local", directory,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            returned = json.dumps({"choices": [{"message": {"content": json.dumps({"response": "checked"})}}]}).encode()
            with patch("framework.adapters.model_adapter.urlopen", return_value=io.BytesIO(returned)) as open_url:
                result = backend.generate_structured("review input", "role", schema)
            request = open_url.call_args.args[0]
            body = json.loads(request.data)
            grammar_path = Path(result["grammar_file"])
            self.assertEqual(request.full_url, "http://127.0.0.1:8080/v1/chat/completions")
            self.assertIn("response_format", body)
            self.assertEqual(body["response_format"]["json_schema"]["schema"], schema)
            self.assertIn('"response"', grammar_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(result["content"]), {"response": "checked"})

        self.assertEqual(
            LlamaServerBackend.server_args("llama-server", "model.gguf", "agent.gbnf"),
            ["llama-server", "--model", "model.gguf", "-c", "8192", "-ngl", "99", "--port", "${PORT}", "--grammar-file", "agent.gbnf"],
        )

    def test_llama_server_rejects_empty_visible_content_without_exposing_reasoning(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "small-local", directory,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            returned = json.dumps({"choices": [{"message": {
                "content": "", "reasoning_content": "private reasoning must not be returned",
            }}]}).encode()
            with patch("framework.adapters.model_adapter.urlopen", side_effect=[
                io.BytesIO(returned), io.BytesIO(returned), io.BytesIO(returned),
            ]):
                with self.assertRaisesRegex(ModelBackendError, "empty visible assistant message") as raised:
                    backend.generate("prompt", "system")
        self.assertNotIn("private reasoning", str(raised.exception))

    def test_llama_server_retries_empty_and_truncated_generations_with_bounded_budgets(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "small-local", directory,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            empty = json.dumps({"choices": [{"message": {"content": "", "reasoning_content": "hidden"}, "finish_reason": "length"}]}).encode()
            complete = json.dumps({"choices": [{"message": {"content": "recovered"}, "finish_reason": "stop"}]}).encode()
            with patch("framework.adapters.model_adapter.urlopen", side_effect=[io.BytesIO(empty), io.BytesIO(complete)]) as open_url:
                result = backend.generate("prompt", "system")
            first_request, second_request = [call.args[0] for call in open_url.call_args_list]
            first_payload, second_payload = [json.loads(request.data) for request in (first_request, second_request)]
        self.assertEqual(result["content"], "recovered")
        self.assertEqual(result["recovery_attempts"], 1)
        self.assertEqual(first_payload["max_tokens"], 1024)
        self.assertEqual(second_payload["max_tokens"], 2048)

    def test_llama_server_retries_length_truncated_content(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "small-local", directory,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            partial = json.dumps({"choices": [{"message": {"content": "partial"}, "finish_reason": "length"}]}).encode()
            complete = json.dumps({"choices": [{"message": {"content": "complete"}, "finish_reason": "stop"}]}).encode()
            with patch("framework.adapters.model_adapter.urlopen", side_effect=[io.BytesIO(partial), io.BytesIO(complete)]) as open_url:
                result = backend.generate("prompt", "system")
        self.assertEqual(result["content"], "complete")
        self.assertEqual(open_url.call_count, 2)

    def test_llama_server_preserves_numeric_usage_and_timing_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend(
                "http://127.0.0.1:8080", "small-local", directory,
                model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest(),
            )
            returned = json.dumps({
                "choices": [{"message": {"content": "answer"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 3, "ignored": "text"},
                "timings": {"prompt_ms": 7.5, "predicted_ms": 12.0, "note": "discard"},
            }).encode()
            with patch("framework.adapters.model_adapter.urlopen", return_value=io.BytesIO(returned)):
                result = backend.generate("prompt", "system")

        self.assertEqual(result["usage"], {"prompt_tokens": 50, "completion_tokens": 3})
        self.assertEqual(result["timings"], {"prompt_ms": 7.5, "predicted_ms": 12.0})

    def test_llama_server_rejects_response_still_truncated_after_bounded_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "small-local", directory,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            partial = json.dumps({"choices": [{"message": {"content": "partial"}, "finish_reason": "length"}]}).encode()
            with patch("framework.adapters.model_adapter.urlopen", side_effect=[
                io.BytesIO(partial), io.BytesIO(partial), io.BytesIO(partial),
            ]) as open_url:
                with self.assertRaisesRegex(ModelBackendError, "remained truncated"):
                    backend.generate("prompt", "system")
            payloads = [json.loads(call.args[0].data) for call in open_url.call_args_list]
        self.assertEqual([payload["max_tokens"] for payload in payloads], [1024, 2048, 4096])

    def test_llama_server_recovery_budget_respects_context_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "small-local", directory,
                                          num_ctx=4096, model_path=model,
                                          model_sha256=hashlib.sha256(b"fixture").hexdigest())
            partial = json.dumps({"choices": [{"message": {"content": "partial"}, "finish_reason": "length"}]}).encode()
            with patch("framework.adapters.model_adapter.urlopen", side_effect=[io.BytesIO(partial), io.BytesIO(partial)]) as open_url:
                with self.assertRaisesRegex(ModelBackendError, "remained truncated"):
                    backend.generate("prompt", "system",)
        payloads = [json.loads(call.args[0].data) for call in open_url.call_args_list]
        self.assertEqual([payload["max_tokens"] for payload in payloads], [1024, 2048])

    def test_llama_server_retry_reserves_context_for_large_post_tool_prompts(self):
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend(
                "http://127.0.0.1:8080", "small-local", directory, num_ctx=8192,
                model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest(),
            )
            partial = json.dumps({"choices": [{"message": {"content": "partial"}, "finish_reason": "length"}]}).encode()
            complete = json.dumps({"choices": [{"message": {"content": "complete"}, "finish_reason": "stop"}]}).encode()
            prompt = "word " * 4773
            with patch("framework.adapters.model_adapter.urlopen", side_effect=[io.BytesIO(partial), io.BytesIO(complete)]) as open_url:
                result = backend._request(prompt, "", options={"num_predict": 2048})
        payloads = [json.loads(call.args[0].data) for call in open_url.call_args_list]
        self.assertEqual(result["content"], "complete")
        self.assertEqual(payloads[0]["max_tokens"], 2048)
        self.assertEqual(payloads[1]["max_tokens"], 8192 - 4773 - 512)

    def test_agent_tool_turn_uses_structured_schema_and_parses_arguments(self):
        class GrammarBackend:
            supports_grammar = True
            model_name = "mock"
            schema = None

            def generate_structured(self, prompt, system, schema, **kwargs):
                self.schema = schema
                self.options = kwargs["options"]
                return {"content": json.dumps({
                    "response": "", "tool_calls": [{"tool": "parse_log", "arguments": {"path": "events.log"}}],
                })}

            def generate(self, *args, **kwargs):
                raise AssertionError("grammar-supported agent must request structured output")

        backend = GrammarBackend()
        agent = create_role_agent("log_analyst", backend, allowed_tools=("parse_log",))
        parsed = agent._generate_constrained("inspect", "system", ("parse_log",))
        self.assertEqual(parsed["tool_calls"][0]["function"]["arguments"], {"path": "events.log"})
        self.assertEqual(backend.options["num_predict"], 1024)
        self.assertIn("tool_calls", backend.schema["properties"])
        self.assertIn("oneOf", backend.schema["properties"]["tool_calls"]["items"])
        self.assertEqual(backend.schema["properties"]["tool_calls"]["maxItems"], 1)


if __name__ == "__main__":
    unittest.main()

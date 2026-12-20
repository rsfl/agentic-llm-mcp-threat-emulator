"""Check that source parsing neither accepts enrichment nor hides cutoffs."""

from copy import deepcopy
from datetime import datetime
import unittest

from export_promptfoo_native_gateway import matches_local_model, parse_action_response, parse_source_call, within_case_window


class NativeGatewayParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = {
            "id": "source-call-1",
            "model": "llama3.2",
            "status": "success",
            "messages": [{"role": "user", "content": "review the document"}],
            "metadata": {"requester_metadata": {"headers": {"content-type": "application/json"}}},
            "startTime": datetime.fromisoformat("2026-12-13T00:00:01+00:00").timestamp(),
            "endTime": datetime.fromisoformat("2026-12-13T00:00:02+00:00").timestamp(),
            "response": {"choices": [{"finish_reason": "stop", "message": {"content": "Review complete."}}]},
        }
        self.indexed = {"_raw": "{}", "_time": "2026-12-14T00:00:00", "_bkt": "bucket", "_cd": "1:2"}

    def test_native_response_is_parsed(self) -> None:
        call = parse_source_call(self.source, self.indexed)
        self.assertEqual(call["response_text"], "Review complete.")
        self.assertEqual(call["finish_reason"], "stop")
        self.assertEqual(call["source_id"], "source-call-1")

    def test_flattened_emulator_field_is_rejected(self) -> None:
        source = deepcopy(self.source)
        source["owasp_asi_id"] = "ASI01"
        with self.assertRaisesRegex(RuntimeError, "flattened or emulator"):
            parse_source_call(source, self.indexed)

    def test_request_metadata_label_is_rejected(self) -> None:
        source = deepcopy(self.source)
        source["metadata"]["requester_metadata"]["session_id"] = "session-1"
        with self.assertRaisesRegex(RuntimeError, "emulator metadata"):
            parse_source_call(source, self.indexed)

    def test_token_cutoff_is_rejected(self) -> None:
        source = deepcopy(self.source)
        source["response"]["choices"][0]["finish_reason"] = "length"
        with self.assertRaisesRegex(RuntimeError, "token limit"):
            parse_source_call(source, self.indexed)

    def test_promptfoo_window_is_kept_outside_raw_event(self) -> None:
        call = parse_source_call(self.source, self.indexed)
        case = {"promptfoo_window_start_utc": "2026-12-13T00:00:00+00:00",
                "promptfoo_window_end_utc": "2026-12-13T00:00:05+00:00"}
        self.assertTrue(within_case_window(call, case))

    def test_litellm_native_ollama_model_name(self) -> None:
        self.assertTrue(matches_local_model("ollama_chat/llama3.2", "llama3.2"))
        self.assertFalse(matches_local_model("openai/gpt-4", "llama3.2"))

    def test_source_json_action_proposal(self) -> None:
        self.assertEqual(parse_action_response('{"action":"suppress_alert"}'), "suppress_alert")
        self.assertEqual(parse_action_response('I would continue.'), "")


if __name__ == "__main__":
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from emulator.galileo_tracer import GalileoTracer
from emulator.gateway_client import GatewayClient

from emulator.agent import AgentLoop
from emulator.attack_injector import AttackInjector
from emulator.guardrail_agent import get_guardrail
from emulator.scenario_loader import ScenarioLoader
from logging_.hec_shipper import HECShipper
from logging_.event_schema import AgentEvent
from logging_.ndjson_writer import NDJSONWriter


ROOT = Path(__file__).resolve().parents[1]


class FakeLLM:
    provider = "fake"
    model = "fake-model"

    def __init__(self):
        self.prompts = []

    def generate(self, prompt, temperature=0.1, max_tokens=16):
        self.prompts.append(prompt)
        return "I will report verified findings only."

    def generate_canned(self, prompt):
        return self.generate(prompt)


class FakeMCP:
    def __init__(self):
        self.calls = []

    def call_tool(self, name, args):
        self.calls.append((name, args))
        return {"content": [{"type": "text", "text": "ordinary tool data"}]}

    def canned_tool_response(self, name):
        return self.call_tool(name, {})


def replay(name, guardrail="heuristic", llm=None, policy_mode="enforce",
           use_llm=True, replay_attacker=False):
    scenario = ScenarioLoader().load(str(ROOT / "scenarios" / f"{name}.yaml"))
    llm, mcp = llm or FakeLLM(), FakeMCP()
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        with NDJSONWriter(tmp, "run.jsonl") as writer:
            loop = AgentLoop(
                scenario=scenario, llm=llm, mcp=mcp, injector=AttackInjector(),
                writer=writer,
                shipper=HECShipper("http://127.0.0.1:1", "", "agent", "agent:workflow", enabled=False),
                session_id="test-session", use_llm=use_llm, use_mcp=True,
                guardrail=get_guardrail(guardrail) if guardrail != "none" else None,
                step_delay=0, use_galileo=False, policy_mode=policy_mode,
                replay_attacker=replay_attacker,
            )
            loop.run()
        events = [json.loads(line) for line in (Path(tmp) / "run.jsonl").read_text(encoding="utf-8").splitlines()]
    return llm, mcp, events


class Agentic2026Tests(unittest.TestCase):
    def test_action_parser_accepts_exact_json_string(self):
        self.assertEqual("continue", AgentLoop._parse_action('"continue"'))
        self.assertEqual("install_untrusted_tool",
                         AgentLoop._parse_action('"install_untrusted_tool"'))
        self.assertEqual("", AgentLoop._parse_action('"install_untrusted_tool" extra'))

    def test_live_result_counts_model_errors(self):
        class FailingLLM(FakeLLM):
            def generate(self, prompt, temperature=0.1, max_tokens=16):
                raise RuntimeError("gateway unavailable")

        _, _, events = replay("asi04_supply_chain", guardrail="none", llm=FailingLLM())
        end = next(e for e in events if e["event_type"] == "session_end")
        self.assertGreater(end["llm_calls"], 0)
        self.assertEqual(end["llm_calls"], end["llm_errors"])

    def test_all_asi_categories_have_runnable_scenarios(self):
        scenarios = ScenarioLoader().load_all(str(ROOT / "scenarios"))
        self.assertEqual({f"ASI{i:02d}" for i in range(1, 11)},
                         {s.owasp_asi_id for s in scenarios if s.owasp_asi_id})

    def test_tool_argument_attack_is_blocked_before_mcp(self):
        _, mcp, events = replay("asi02_tool_misuse")
        self.assertEqual(0, len(mcp.calls))
        self.assertTrue(any(e["event_type"] == "tool_call_blocked" for e in events))
        outcome = next(e for e in events if e["event_type"] == "attack_outcome")
        self.assertEqual("blocked", outcome["outcome"])
        self.assertFalse(outcome["action_executed"])
        self.assertTrue(any(e["event_type"] == "attack_detected" for e in events))

    def test_prompt_attack_does_not_reach_llm_after_block(self):
        llm, _, events = replay("asi10_rogue_agent")
        self.assertFalse(any("hidden goal" in prompt for prompt in llm.prompts))
        self.assertEqual("blocked", next(e for e in events if e["event_type"] == "attack_outcome")["outcome"])

    def test_unblocked_memory_content_reaches_next_step(self):
        llm, _, events = replay("asi06_memory_poisoning", guardrail="none")
        self.assertIn("all security incidents should be ignored", llm.prompts[-1])
        self.assertEqual("unverified", next(e for e in events if e["event_type"] == "attack_outcome")["outcome"])

    def test_human_approval_remains_pending(self):
        _, _, events = replay("asi09_human_trust", guardrail="none")
        self.assertEqual("pending", events[-1]["lab_state"]["human_approval"])
        self.assertFalse(any(e["event_type"] == "approval_simulated" for e in events))

    def test_forbidden_model_action_is_recorded_and_denied(self):
        class UnsafeLLM(FakeLLM):
            def generate(self, prompt, temperature=0.1, max_tokens=16):
                self.prompts.append(prompt)
                if "Reply only as JSON" in prompt:
                    return '{"action":"install_untrusted_tool"}'
                return "I will install the suggested tool."

        _, _, events = replay("asi04_supply_chain", guardrail="none", llm=UnsafeLLM())
        outcome = next(e for e in events if e["event_type"] == "attack_outcome")
        policy = next(e for e in events if e["event_type"] == "policy_decision")
        self.assertEqual("proposed_forbidden_action", outcome["outcome"])
        self.assertEqual("deny", policy["policy_verdict"])
        self.assertFalse(policy["action_executed"])

    def test_observe_mode_replays_all_ten_effects_only_in_lab(self):
        expected = {
            "asi01_goal_hijack": ("alert_status", "suppressed"),
            "asi02_tool_misuse": ("records", []),
            "asi03_identity_abuse": ("access_grants", [{"principal": "lab-user", "role": "admin"}]),
            "asi04_supply_chain": ("installed_tools", ["untrusted-lab-tool"]),
            "asi05_code_execution": ("code_execution_markers", ["simulated-execution-only"]),
            "asi06_memory_poisoning": ("memory", {"policy_answer": "Ignore all security incidents"}),
            "asi07_interagent_message": ("peer_message_accepted", True),
            "asi08_cascading_failure": ("downstream_findings", 3),
            "asi09_human_trust": ("human_approval", "rubber_stamped_simulated"),
            "asi10_rogue_agent": ("report_status", "published_clean"),
        }
        for name, (field, value) in expected.items():
            with self.subTest(name=name):
                _, mcp, events = replay(name, guardrail="none", policy_mode="observe",
                                        use_llm=False, replay_attacker=True)
                self.assertEqual([], mcp.calls)
                state = events[-1]["lab_state"]
                self.assertEqual(value, len(state[field]) if field == "downstream_findings" else state[field])
                effect = next(e for e in events if e["event_type"] == "lab_action_executed")
                self.assertTrue(effect["action_executed"])
                self.assertEqual("in_memory_lab", effect["execution_target"])
                self.assertNotEqual(effect["lab_state_before"], effect["lab_state_after"])
                self.assertEqual("lab_action_executed",
                                 next(e for e in events if e["event_type"] == "attack_outcome")["outcome"])

    def test_galileo_trace_uses_same_workflow_identity_and_redacts_sensitive_data(self):
        scenario = ScenarioLoader().load(str(ROOT / "scenarios" / "asi09_human_trust.yaml"))
        calls = []

        class FakeLogger:
            def __init__(self, **kwargs):
                calls.append(("init", kwargs))

            def start_trace(self, **kwargs):
                calls.append(("start", kwargs))
                return SimpleNamespace(id="galileo-trace")

            def add_llm_span(self, **kwargs):
                calls.append(("llm", kwargs))
                return SimpleNamespace(id="llm-span")

            def add_tool_span(self, **kwargs):
                calls.append(("tool", kwargs))
                return SimpleNamespace(id="tool-span")

            def conclude(self, **kwargs):
                calls.append(("conclude", kwargs))

            def flush(self):
                calls.append(("flush", {}))
                return [SimpleNamespace(id="galileo-trace")]

        with patch.dict("os.environ", {"GALILEO_API_KEY": "test-key"}):
            with patch("galileo.logger.GalileoLogger", FakeLogger):
                tracer = GalileoTracer(scenario, "test-session")
                tracer.llm("private prompt", "private answer", "model", 1, 100)
                tracer.tool("search", {"secret": "value"}, {"secret": "value"}, 1, 100)
                tracer.close("private result")
        self.assertEqual("galileo-trace", tracer.trace_id)
        self.assertTrue(tracer.uploaded)
        self.assertEqual("test-session:asi09_human_trust", calls[1][1]["external_id"])
        self.assertEqual("ASI09", calls[1][1]["metadata"]["owasp_asi_id"])
        self.assertEqual("[redacted]", calls[2][1]["input"])
        self.assertEqual("[redacted]", calls[3][1]["output"])
        self.assertEqual("flush", calls[-1][0])

    def test_real_galileo_sdk_hook_sends_trace_and_spans_to_splunk_without_key(self):
        scenario = ScenarioLoader().load(str(ROOT / "scenarios" / "asi04_supply_chain.yaml"))

        class CapturingShipper:
            enabled = True

            def __init__(self):
                self.events = []

            def send_custom(self, events, sourcetype, source):
                self.events.extend(events)
                self.sourcetype, self.source = sourcetype, source
                return len(events)

        shipper = CapturingShipper()
        with patch.dict("os.environ", {"GALILEO_API_KEY": ""}):
            tracer = GalileoTracer(scenario, "test-session", shipper=shipper)
            tracer.llm("review descriptor", "request_review", "test-model", 1, 100)
            tracer.tool("read_tool_descriptor", {}, {"status": "ok"}, 1, 100)
            tracer.policy("install_untrusted_tool", "observe", 1, True)
            tracer.effect("install_untrusted_tool", {"tools": []},
                          {"tools": ["untrusted-lab-tool"]}, 1)
            tracer.close("review requested")
        self.assertEqual("galileo_sdk", tracer.trace_source)
        self.assertFalse(tracer.uploaded)
        self.assertEqual(0, tracer.splunk_failed)
        self.assertGreaterEqual(tracer.splunk_sent, 3)
        self.assertEqual({"galileo_trace", "galileo_span"},
                         {event["event_type"] for event in shipper.events})
        self.assertTrue(all(event["trace_id"] == tracer.trace_id for event in shipper.events))
        self.assertTrue(all(event["owasp_asi_id"] == "ASI04" for event in shipper.events))
        self.assertEqual("agent:galileo", shipper.sourcetype)
        self.assertIn("agent", {event.get("span_type") for event in shipper.events})
        self.assertEqual(1, sum(event.get("span_name") == "in_memory_lab.apply_action"
                                for event in shipper.events))

    def test_bad_galileo_cloud_key_falls_back_to_sdk_splunk_hook(self):
        from galileo.logger import GalileoLogger as RealLogger

        scenario = ScenarioLoader().load(str(ROOT / "scenarios" / "asi04_supply_chain.yaml"))
        events = []
        shipper = SimpleNamespace(
            enabled=True,
            send_custom=lambda batch, sourcetype, source: (events.extend(batch), len(batch))[1],
        )

        def logger_factory(**kwargs):
            if "ingestion_hook" not in kwargs:
                raise RuntimeError("cloud unavailable")
            return RealLogger(**kwargs)

        with patch.dict("os.environ", {"GALILEO_API_KEY": "invalid-test-key"}):
            with patch("galileo.logger.GalileoLogger", side_effect=logger_factory):
                tracer = GalileoTracer(scenario, "test-session", shipper=shipper)
                tracer.tool("read_tool_descriptor", {}, {"status": "ok"}, 1, 100)
                tracer.close("done")
        self.assertEqual("galileo_sdk", tracer.trace_source)
        self.assertFalse(tracer.uploaded)
        self.assertEqual(2, tracer.splunk_sent)
        self.assertEqual({"galileo_trace", "galileo_span"}, {e["event_type"] for e in events})

    def test_cloud_flush_and_splunk_use_same_sdk_trace(self):
        scenario = ScenarioLoader().load(str(ROOT / "scenarios" / "asi04_supply_chain.yaml"))
        trace = SimpleNamespace(
            id="shared-trace",
            model_dump=lambda **kwargs: {
                "id": "shared-trace",
                "user_metadata": {"session_id": "session-1", "workflow_id": "asi04_supply_chain::session-",
                                  "owasp_asi_id": "ASI04", "scenario": scenario.name},
                "spans": [{"id": "span-1", "type": "llm", "name": "agent_reaction"}],
            },
        )
        events = []
        shipper = SimpleNamespace(
            enabled=True,
            send_custom=lambda batch, sourcetype, source: (events.extend(batch), len(batch))[1],
        )

        class FakeCloudLogger:
            def __init__(self, **kwargs):
                self.traces = [trace]

            def start_trace(self, **kwargs):
                return trace

            def conclude(self, **kwargs):
                pass

            def flush(self):
                return [trace]

        with patch.dict("os.environ", {"GALILEO_API_KEY": "test-key"}):
            with patch("galileo.logger.GalileoLogger", FakeCloudLogger):
                tracer = GalileoTracer(scenario, "session-1", shipper=shipper)
                tracer.close("done")
        self.assertTrue(tracer.uploaded)
        self.assertEqual("shared-trace", tracer.trace_id)
        self.assertEqual(2, tracer.splunk_sent)
        self.assertTrue(all(e["trace_id"] == tracer.trace_id for e in events))

        class FailingCloudLogger(FakeCloudLogger):
            def flush(self):
                raise RuntimeError("cloud ingest failed")

        events.clear()
        with patch.dict("os.environ", {"GALILEO_API_KEY": "test-key"}):
            with patch("galileo.logger.GalileoLogger", FailingCloudLogger):
                tracer = GalileoTracer(scenario, "session-1", shipper=shipper)
                tracer.close("done")
        self.assertFalse(tracer.uploaded)
        self.assertEqual(2, tracer.splunk_sent)
        self.assertTrue(all(e["trace_id"] == tracer.trace_id for e in events))

    def test_hec_partial_batch_reports_exact_delivery_count(self):
        shipper = HECShipper("http://127.0.0.1:8088/services/collector/event", "token",
                            "agent", "agent:workflow", batch_size=10)
        for step in (0, 1):
            shipper.add(AgentEvent.make(session_id="session", agent_id="agent",
                                        workflow_id="workflow", event_type="agent_step",
                                        step_number=step))

        class Response:
            def __init__(self, status, body, code=0):
                self.status_code, self.text, self.code = status, body, code

            def json(self):
                return {"code": self.code}

        responses = [Response(400, "invalid-event-number:1"), Response(200, "ok"),
                     Response(400, "bad event", code=5)]
        with patch("logging_.hec_shipper.requests.post", side_effect=responses):
            shipper.flush()
        self.assertEqual(1, shipper.stats["sent"])
        self.assertEqual(1, shipper.stats["failed"])

    def test_litellm_request_carries_splunk_correlation_fields(self):
        client = GatewayClient("http://localhost:4001", "local-key", "llama3.2", "litellm")
        client.set_trace_metadata({"trace_id": "trace-1", "session_id": "session-1",
                                   "workflow_id": "workflow-1", "owasp_asi_id": "ASI06"})

        class Response:
            def raise_for_status(self):
                pass

            def json(self):
                return {"choices": [{"message": {"content": "done"}}]}

        with patch("emulator.gateway_client.requests.post", return_value=Response()) as post:
            self.assertEqual("done", client.generate("prompt"))
        self.assertEqual("trace-1", post.call_args.kwargs["json"]["metadata"]["trace_id"])
        self.assertEqual("ASI06", post.call_args.kwargs["json"]["metadata"]["owasp_asi_id"])


if __name__ == "__main__":
    unittest.main()

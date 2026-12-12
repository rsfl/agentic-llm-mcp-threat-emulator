"""Capture Galileo SDK traces and send them to Splunk and optionally Galileo."""

from __future__ import annotations

import json
import os
import sys
import uuid
from time import perf_counter_ns


class GalileoTracer:
    def __init__(self, scenario, session_id: str, enabled: bool = True, shipper=None) -> None:
        self.logger = None
        self._shipper = shipper
        self._cloud = bool(os.environ.get("GALILEO_API_KEY"))
        self.splunk_sent = 0
        self.splunk_failed = 0
        # A local ID still joins agent and LiteLLM events when the SDK is absent.
        self.trace_id = uuid.uuid4().hex
        self.trace_source = "local"
        self.last_span_id = ""
        self.uploaded = False
        self._started = perf_counter_ns()
        self._sensitive = (
            scenario.data.contains_pii or scenario.data.contains_credentials
            or scenario.data.classification in {"confidential", "restricted"}
        )
        if not enabled or (not self._cloud and not (shipper and shipper.enabled)):
            return
        try:
            from galileo.logger import GalileoLogger

            project = os.environ.get("GALILEO_PROJECT", "agentic-threat-emulator")
            stream = os.environ.get("GALILEO_LOG_STREAM", "owasp-agentic-2026")
            # With no key, the SDK's ingestion hook delivers its completed
            # trace directly to Splunk. With a key, flush uploads to Galileo;
            # the same SDK trace objects are then also sent to Splunk.
            if self._cloud:
                try:
                    self.logger = GalileoLogger(project=project, log_stream=stream)
                except Exception as exc:
                    print(f"[Galileo] cloud unavailable; using Splunk trace sink: {exc}", file=sys.stderr)
                    self._cloud = False
            if not self._cloud:
                self.logger = GalileoLogger(project=project, log_stream=stream,
                                            ingestion_hook=self._ingest_hook)
            trace = self.logger.start_trace(
                input="[redacted]" if self._sensitive else scenario.agent_goal,
                name=scenario.name,
                external_id=f"{session_id}:{scenario.name}",
                metadata={
                    "session_id": session_id,
                    "scenario": scenario.name,
                    "workflow_id": f"{scenario.name}::{session_id[:8]}",
                    "owasp_asi_id": scenario.owasp_asi_id,
                },
                tags=[scenario.owasp_asi_id] if scenario.owasp_asi_id else [],
            )
            self.trace_id = str(trace.id)
            self.trace_source = "galileo" if self._cloud else "galileo_sdk"
        except Exception as exc:
            print(f"[Galileo] tracing disabled: {exc}", file=sys.stderr)
            self.logger = None

    def _trace_events(self, traces) -> list[dict]:
        events = []
        for trace in traces:
            data = trace.model_dump(mode="json", exclude_none=True)
            metadata = data.get("user_metadata") or {}
            base = {
                "trace_id": str(data["id"]),
                "session_id": metadata.get("session_id", ""),
                "workflow_id": metadata.get("workflow_id", ""),
                "owasp_asi_id": metadata.get("owasp_asi_id", ""),
                "scenario": metadata.get("scenario", ""),
                "telemetry_source": "galileo_sdk",
            }
            events.append({**base, "event_type": "galileo_trace", "trace": data})

            def add_spans(spans: list[dict], parent_id: str) -> None:
                for span in spans:
                    span_id = str(span.get("id", ""))
                    events.append({
                        **base, "event_type": "galileo_span",
                        "span_id": span_id, "parent_span_id": parent_id,
                        "span_type": span.get("type", ""),
                        "span_name": span.get("name", ""),
                        "span": span,
                    })
                    add_spans(span.get("spans") or [], span_id)

            add_spans(data.get("spans") or [], str(data["id"]))
        return events

    def _send_splunk_traces(self, traces) -> None:
        if not self._shipper or not self._shipper.enabled:
            return
        events = self._trace_events(traces)
        sent = self._shipper.send_custom(events, "agent:galileo", "galileo:sdk")
        self.splunk_sent += sent
        self.splunk_failed += len(events) - sent
        if sent != len(events):
            raise RuntimeError(f"Splunk accepted {sent}/{len(events)} Galileo trace records")

    def _ingest_hook(self, request) -> None:
        self._send_splunk_traces(request.traces)

    def _record(self, method: str, **kwargs) -> None:
        if self.logger is None:
            return
        try:
            span = getattr(self.logger, method)(**kwargs)
            self.last_span_id = str(span.id)
        except Exception as exc:
            print(f"[Galileo] span failed: {exc}", file=sys.stderr)

    def llm(self, prompt: str, response: str, model: str, step: int, duration_ns: int,
            name: str = "agent_reaction") -> None:
        self._record(
            "add_llm_span",
            input="[redacted]" if self._sensitive else prompt,
            output="[redacted]" if self._sensitive else response,
            model=model,
            name=name,
            duration_ns=duration_ns,
            step_number=step,
        )

    def tool(self, name: str, args: dict, result: dict, step: int, duration_ns: int) -> None:
        self._record(
            "add_tool_span",
            input="[redacted]" if self._sensitive else json.dumps(args, ensure_ascii=False),
            output="[redacted]" if self._sensitive else json.dumps(result, ensure_ascii=False),
            name=name,
            duration_ns=duration_ns,
            step_number=step,
        )

    def policy(self, action: str, verdict: str, step: int, executed: bool) -> None:
        if self.logger is None:
            return
        try:
            span = self.logger.add_agent_span(
                input=action,
                output=verdict,
                name="policy_decision",
                step_number=step,
                metadata={"policy_verdict": verdict, "action_executed": executed},
            )
            if span is not None:
                self.last_span_id = str(span.id)
                self.logger.conclude(output=verdict)
        except Exception as exc:
            print(f"[Galileo] policy span failed: {exc}", file=sys.stderr)

    def effect(self, action: str, before: dict, after: dict, step: int) -> None:
        self._record(
            "add_tool_span",
            input="[redacted]" if self._sensitive else action,
            output="[redacted]" if self._sensitive else json.dumps(
                {"before": before, "after": after}, ensure_ascii=False
            ),
            name="in_memory_lab.apply_action",
            step_number=step,
            metadata={"simulated": True, "execution_target": "in_memory_lab"},
        )

    def close(self, output: str) -> None:
        if self.logger is None:
            return
        try:
            self.logger.conclude(
                output="[redacted]" if self._sensitive else output,
                duration_ns=perf_counter_ns() - self._started,
            )
            traces = list(getattr(self.logger, "traces", [])) if self._cloud else []
            try:
                flushed = self.logger.flush()
                self.uploaded = bool(flushed) if self._cloud else False
            finally:
                if self._cloud:
                    self._send_splunk_traces(traces)
        except Exception as exc:
            print(f"[Galileo] flush failed: {exc}", file=sys.stderr)

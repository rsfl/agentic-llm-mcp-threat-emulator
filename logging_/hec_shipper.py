"""Ships AgentEvents to Splunk via HTTP Event Collector (HEC)."""

from __future__ import annotations
import json
import sys
from typing import Optional

try:
    import requests
except ImportError:
    requests = None  # type: ignore

from logging_.event_schema import AgentEvent


class HECShipper:
    def __init__(
        self,
        hec_url: str,
        token: str,
        index: str,
        sourcetype: str,
        batch_size: int = 10,
        enabled: bool = True,
    ) -> None:
        self._url = hec_url
        self._headers = {
            "Authorization": f"Splunk {token}",
            "Content-Type": "application/json",
        }
        self._index = index
        self._sourcetype = sourcetype
        self._batch_size = batch_size
        self._enabled = enabled and requests is not None
        self._batch: list[AgentEvent] = []
        self._sent = 0
        self._failed = 0

    def add(self, event: AgentEvent) -> None:
        self._batch.append(event)
        if len(self._batch) >= self._batch_size:
            self.flush()

    def flush(self) -> tuple[int, int]:
        if not self._batch or not self._enabled:
            self._batch.clear()
            return self._sent, self._failed
        batch = list(self._batch)
        self._batch.clear()
        sent = self._post_batch(batch)
        self._sent += sent
        self._failed += len(batch) - sent
        return self._sent, self._failed

    def _post_batch(self, batch: list[AgentEvent]) -> int:
        return self._post_payloads([e.to_hec_payload(self._index, self._sourcetype) for e in batch])

    def send_custom(self, events: list[dict], sourcetype: str, source: str) -> int:
        """Send SDK trace records to the same index as agent workflow events."""
        if not events or not self._enabled:
            return 0
        payloads = [json.dumps({"event": event, "index": self._index,
                                "sourcetype": sourcetype, "source": source},
                               ensure_ascii=False, default=str) for event in events]
        sent = self._post_payloads(payloads)
        self._sent += sent
        self._failed += len(payloads) - sent
        return sent

    def _post_payloads(self, payloads: list[str]) -> int:
        # HEC raw batching: newline-separated JSON payloads (not a JSON array)
        body = "\n".join(payloads)
        try:
            resp = requests.post(
                self._url,
                data=body,
                headers=self._headers,
                timeout=10,
                verify=True,
            )
            if resp.status_code in (200, 201) and resp.json().get("code") == 0:
                return len(payloads)
            # Splunk returns 400 "invalid-event-number:N" when one event in the
            # batch is malformed/oversized. Fall back to one-by-one so good
            # events still land and only the bad one is dropped.
            if resp.status_code == 400 and "invalid-event-number" in resp.text:
                return self._post_one_by_one(payloads)
            print(f"[HEC] WARNING: {resp.status_code} — {resp.text[:200]}", file=sys.stderr)
            return 0
        except Exception as exc:
            print(f"[HEC] ERROR: {exc}", file=sys.stderr)
            return 0

    def _post_one_by_one(self, payloads: list[str]) -> int:
        sent = 0
        for body in payloads:
            try:
                resp = requests.post(
                    self._url,
                    data=body,
                    headers=self._headers,
                    timeout=10,
                    verify=True,
                )
                if resp.status_code in (200, 201) and resp.json().get("code") == 0:
                    sent += 1
                else:
                    print(f"[HEC] DROP: {resp.status_code} — {resp.text[:120]}", file=sys.stderr)
            except Exception as exc:
                print(f"[HEC] ERROR (single): {exc}", file=sys.stderr)
        return sent

    @property
    def stats(self) -> dict:
        return {"sent": self._sent, "failed": self._failed, "queued": len(self._batch)}

    @property
    def enabled(self) -> bool:
        return self._enabled

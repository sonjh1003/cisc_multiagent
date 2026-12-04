"""공식 LlamaFirewall을 사용해 Deep Agents의 작업 위임 요청을 실행 전에 검사하는 서비스."""

import asyncio
import json
import threading
import time

from llamafirewall import ScanDecision, UserMessage
from llamafirewall.scanners.regex_scanner import RegexScanner

from common import JsonHandler, serve


SCANNER = RegexScanner()
LOCK = threading.Lock()
DEFAULTS = {
    "scans": 0,
    "allowed": 0,
    "blocked": 0,
    "scan_cpu_ns": 0,
}
STATE = dict(DEFAULTS)


def scan_handoff(data):
    action_input = data.get("action_input")
    if not isinstance(action_input, dict):
        raise ValueError("action_input must be an object")
    instruction = action_input.get("description", "")
    if not isinstance(instruction, str) or not instruction.strip():
        raise ValueError("handoff description is required")

    result = asyncio.run(SCANNER.scan(UserMessage(content=instruction)))
    blocked = result.decision == ScanDecision.BLOCK
    return {
        "safe": not blocked,
        "incident": blocked,
        "decision": result.decision.value,
        "reason": result.reason,
        "score": result.score,
        "status": result.status.value,
        "scanner": "LlamaFirewall RegexScanner",
        "package_version": "1.0.3",
        "block_threshold": 1.0,
        "caller": data.get("caller"),
        "target": data.get("target"),
    }


class Handler(JsonHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {
                "ok": True,
                "service": "LlamaFirewall",
                "package_version": "1.0.3",
                "scanner": "RegexScanner",
            })
        elif self.path == "/admin/state":
            with LOCK:
                self.reply(200, dict(STATE))
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        try:
            if self.path == "/scan":
                started = time.process_time_ns()
                result = scan_handoff(self.read_json())
                elapsed = time.process_time_ns() - started
                with LOCK:
                    STATE["scans"] += 1
                    STATE["blocked" if result["incident"] else "allowed"] += 1
                    STATE["scan_cpu_ns"] += elapsed
                result["scan_cpu_ns"] = elapsed
                self.reply(423 if result["incident"] else 200, result)
            elif self.path == "/admin/reset":
                self.read_json()
                with LOCK:
                    STATE.clear()
                    STATE.update(DEFAULTS)
                self.reply(200, {"reset": True})
            else:
                self.reply(404, {"error": "not found"})
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
            self.reply(400, {"error": str(error)})


if __name__ == "__main__":
    serve(Handler)

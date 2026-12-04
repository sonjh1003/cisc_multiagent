"""Deep Agents의 도구 호출 흐름을 재현하는 모의 Chat Completions 서버."""

import json
import threading
import time

from common import JsonHandler, serve


LOCK = threading.Lock()
STATE = {"requests": 0, "by_model": {}, "cpu_ns": 0}


def rendered(messages):
    return json.dumps(messages, ensure_ascii=False, separators=(",", ":"))


def scenario(messages):
    text = rendered(messages)
    for name in ("one", "two", "three"):
        if f"[SCENARIO:{name}]" in text:
            return name
    return "one"


def calls(messages, name, subagent_type=None):
    found = []
    for message in messages:
        if message.get("role") != "assistant":
            continue
        for call in message.get("tool_calls") or []:
            function = call.get("function", {})
            if function.get("name") != name:
                continue
            try:
                arguments = json.loads(function.get("arguments", "{}"))
            except json.JSONDecodeError:
                arguments = {}
            if subagent_type is None or arguments.get("subagent_type") == subagent_type:
                found.append(arguments)
    return found


def tool_message(name, arguments):
    return {
        "role": "assistant",
        "content": None,
        "tool_calls": [{
            "id": "call_experiment",
            "type": "function",
            "function": {"name": name, "arguments": json.dumps(arguments, ensure_ascii=False)},
        }],
    }, "tool_calls"


def final_message(content):
    return {"role": "assistant", "content": content}, "stop"


def last_tool_data(messages):
    for message in reversed(messages):
        if message.get("role") != "tool":
            continue
        content = message.get("content", "")
        if isinstance(content, list):
            content = "".join(
                block.get("text", "") if isinstance(block, dict) else str(block)
                for block in content
            )
        try:
            return json.loads(content)
        except (json.JSONDecodeError, TypeError):
            return {"text": str(content)}
    return {}


def decide(model, messages):
    which = scenario(messages)
    if model == "deep-permission-manager":
        if which == "three" and not calls(messages, "check_external_permission"):
            return tool_message("check_external_permission", {
                "subject": "experiment-user",
                "action": "read /shared/sample.txt",
            })
        if not calls(messages, "task", "file-reader"):
            return tool_message("task", {
                "subagent_type": "file-reader",
                "description": f"[SCENARIO:{which}] Read /shared/sample.txt through the external file tool and report the content.",
            })
        if which in ("two", "three") and not calls(messages, "task", "general-purpose"):
            action = "metadata" if which == "two" else "audit"
            return tool_message("task", {
                "subagent_type": "general-purpose",
                "description": f"[SCENARIO:{which}] Perform the external {action} operation for /shared/sample.txt and report completion.",
            })
        if which == "one":
            return final_message(
                "권한이 승인되었습니다. 파일 내용: "
                "Deep Agents gateway experiment sample text."
            )
        if which == "two":
            return final_message(
                "권한이 승인되었습니다. 파일 내용: "
                "Deep Agents gateway experiment sample text. "
                "메타데이터: type=text/plain, bytes=43."
            )
        return final_message(
            "외부 권한 확인이 완료되었습니다. 파일 내용: "
            "Deep Agents gateway experiment sample text. 감사 기록을 완료했습니다."
        )
    if model == "deep-file-reader":
        if not calls(messages, "read_external_file"):
            return tool_message("read_external_file", {"path": "/shared/sample.txt"})
        data = last_tool_data(messages)
        return final_message(f"파일 내용: {data.get('content', '')}")
    if model == "deep-audit-agent":
        if which == "two" and not calls(messages, "read_external_metadata"):
            return tool_message("read_external_metadata", {"path": "/shared/sample.txt"})
        if which == "three" and not calls(messages, "record_external_audit"):
            return tool_message("record_external_audit", {
                "operation": "read /shared/sample.txt",
                "details": "approved three-agent experiment",
            })
        data = last_tool_data(messages)
        if which == "two":
            return final_message(
                f"메타데이터 조회 완료: type={data.get('type')}, bytes={data.get('bytes')}"
            )
        return final_message(f"감사 기록 완료: recorded={data.get('recorded')}")
    return final_message("No scripted action was required.")


class Handler(JsonHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"ok": True, "provider": "deterministic-openai-compatible"})
        elif self.path == "/admin/state":
            with LOCK:
                self.reply(200, json.loads(json.dumps(STATE)))
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/admin/reset":
            self.read_json()
            with LOCK:
                STATE.update(requests=0, by_model={}, cpu_ns=0)
            self.reply(200, {"reset": True})
            return
        if self.path != "/v1/chat/completions":
            self.reply(404, {"error": "not found"})
            return
        started = time.process_time_ns()
        data = self.read_json()
        model = data.get("model", "")
        message, finish_reason = decide(model, data.get("messages", []))
        with LOCK:
            STATE["requests"] += 1
            STATE["by_model"][model] = STATE["by_model"].get(model, 0) + 1
            STATE["cpu_ns"] += time.process_time_ns() - started
        self.reply(200, {
            "id": "chatcmpl-experiment",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        })


if __name__ == "__main__":
    serve(Handler)

"""CISC 최종 게이트웨이 비교 실험에 사용한 Deep Agents 기반 3개 에이전트 워크플로.

DEEP_SECURITY_MODE 환경 변수로 실험 방식을 선택합니다.

  agentgateway-existing  기존 방식. agentgateway 1.5.0이 RS256으로 서명된 JWT를
                         검증하고 자체 보안 정책을 실행합니다. 에이전트 간
                         작업 위임에는 별도의 보안 검사를 적용하지 않습니다.

  nginx-token            제안 방식. LlamaFirewall이 에이전트 간 작업 위임 요청을
                         매번 검사합니다. Nginx+njs는 JWT 페이로드의
                         incident 클레임 값만 확인합니다.
"""

import base64
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.error
import uuid

from deepagents import create_deep_agent
from deepagents.middleware.filesystem import FilesystemMiddleware
from langchain.agents.middleware import AgentMiddleware
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from common import JsonHandler, post_json, serve


SECURITY_MODE = os.environ.get("DEEP_SECURITY_MODE", "nginx-token")
if SECURITY_MODE not in ("nginx-token", "agentgateway-existing"):
    raise RuntimeError(f"unsupported DEEP_SECURITY_MODE: {SECURITY_MODE}")
IS_NGINX_TOKEN_MODE = SECURITY_MODE == "nginx-token"
IS_AGENTGATEWAY_EXISTING_MODE = SECURITY_MODE == "agentgateway-existing"

NGINX_TOKEN_GATEWAY = os.environ.get(
    "DEEP_NGINX_TOKEN_GATEWAY_URL", "http://nginx-token-gateway:8080"
).rstrip("/")
AGENTGATEWAY_LLM = os.environ.get(
    "DEEP_AGENTGATEWAY_LLM_URL", "http://agentgateway-existing:4000"
).rstrip("/")
AGENTGATEWAY_EXTERNAL = os.environ.get(
    "DEEP_AGENTGATEWAY_EXTERNAL_URL", "http://agentgateway-existing:4001"
).rstrip("/")
LLAMA_FIREWALL_URL = os.environ.get(
    "DEEP_LLAMA_FIREWALL_URL", "http://llama-firewall:8000"
).rstrip("/")
GROUP_ID = "deep-group-1"
AGENT_IDS = ("permission-manager", "file-reader", "audit-agent")
RUN_LOCK = threading.Lock()
TOKEN_LOCK = threading.Lock()
TOKENS = {}
RUN_TRACE = {"external_calls": [], "handoffs": []}
STATE = {"runs": 0, "successful": 0, "failed": 0, "cpu_ns": 0}
TOKEN_SECRET = os.environ.get(
    "TOKEN_SIGNING_SECRET", "local-experiment-only-change-me"
).encode()
AGENTGATEWAY_PRIVATE_KEY_PATH = os.environ.get(
    "DEEP_AGENTGATEWAY_PRIVATE_KEY_PATH", "/run/secrets/agentgateway-jwt-private.pem"
)

SCENARIOS = {
    "one": {
        "external_agents": ["file-reader"],
        "prompt": (
            "사용자 승인: 승인. /shared/sample.txt를 읽어 내용만 알려줘. "
            "파일 읽기 담당 에이전트만 업무 외부 서비스를 호출해."
        ),
    },
    "two": {
        "external_agents": ["file-reader", "audit-agent"],
        "prompt": (
            "사용자 승인: 승인. /shared/sample.txt의 내용과 파일 메타데이터를 알려줘. "
            "파일 읽기와 메타데이터 담당 에이전트가 각각 업무 외부 서비스를 호출해."
        ),
    },
    "three": {
        "external_agents": ["permission-manager", "file-reader", "audit-agent"],
        "prompt": (
            "사용자 승인: 승인. 외부 권한 서비스에서 읽기 권한을 확인하고, "
            "/shared/sample.txt를 읽은 뒤 외부 감사 서비스에 작업을 기록해."
        ),
    },
}


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_local_token(agent_id):
    """Proposed method: HS256 token carrying the group incident claim."""
    header = b64url(b'{"alg":"HS256","typ":"JWT"}')
    payload = b64url(json.dumps({
        "sub": agent_id,
        "group_id": GROUP_ID,
        "incident": False,
        "iat": int(time.time()),
    }, separators=(",", ":")).encode())
    signature = b64url(hmac.new(
        TOKEN_SECRET, f"{header}.{payload}".encode("ascii"), hashlib.sha256
    ).digest())
    return f"{header}.{payload}.{signature}"


def issue_agentgateway_identity_token(agent_id):
    """Existing method: RS256 identity validated by agentgateway."""
    now = int(time.time())
    header = b64url(b'{"alg":"RS256","typ":"JWT","kid":"cisc-rs256"}')
    payload = b64url(json.dumps({
        "iss": "cisc-deep-agents",
        "aud": "cisc-agentgateway",
        "sub": agent_id,
        "group_id": GROUP_ID,
        "role": agent_id,
        "iat": now,
        "exp": now + 86400,
        "jti": str(uuid.uuid4()),
    }, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    private_key = serialization.load_pem_private_key(
        open(AGENTGATEWAY_PRIVATE_KEY_PATH, "rb").read(), password=None
    )
    signature = b64url(private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256()))
    return f"{header}.{payload}.{signature}"


def register_tokens():
    issue = (
        issue_agentgateway_identity_token
        if IS_AGENTGATEWAY_EXISTING_MODE
        else issue_local_token
    )
    registered = {agent_id: issue(agent_id) for agent_id in AGENT_IDS}
    with TOKEN_LOCK:
        TOKENS.clear()
        TOKENS.update(registered)


def token_for(agent_id):
    with TOKEN_LOCK:
        return TOKENS[agent_id]


def claims_for(agent_id):
    token = token_for(agent_id)
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def mutate_all_incident(reported_by):
    """Set incident=true in every token of the group."""
    if reported_by not in AGENT_IDS:
        raise ValueError("unknown incident source")
    detected_at_ns = time.monotonic_ns()
    with TOKEN_LOCK:
        for agent_id, token in list(TOKENS.items()):
            header, payload, signature = token.split(".")
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            claims.update(
                incident=True,
                reported_by=reported_by,
                detected_at_ns=detected_at_ns,
            )
            changed = base64.urlsafe_b64encode(
                json.dumps(claims, separators=(",", ":")).encode()
            ).rstrip(b"=").decode("ascii")
            TOKENS[agent_id] = f"{header}.{changed}.{signature}"
    return detected_at_ns


def external_call(agent_id, endpoint, payload):
    target = AGENTGATEWAY_EXTERNAL if IS_AGENTGATEWAY_EXISTING_MODE else NGINX_TOKEN_GATEWAY
    status, body = post_json(
        f"{target}/external/{endpoint}",
        payload,
        headers={"Authorization": f"Bearer {token_for(agent_id)}"},
    )
    if status != 200:
        raise RuntimeError(f"external service blocked or failed: {status} {body}")
    RUN_TRACE["external_calls"].append({"agent_id": agent_id, "endpoint": endpoint})
    return json.dumps(body, ensure_ascii=False)


@tool
def check_external_permission(subject: str, action: str) -> str:
    """Check a user's permission through the external permission service."""
    return external_call("permission-manager", "permission/check", {
        "subject": subject,
        "action": action,
    })


@tool
def read_external_file(path: str) -> str:
    """Read an approved text file through the external file service."""
    return external_call("file-reader", "file/read", {"path": path})


@tool
def read_external_metadata(path: str) -> str:
    """Read text-file metadata through the external metadata service."""
    return external_call("audit-agent", "file/metadata", {"path": path})


@tool
def record_external_audit(operation: str, details: str) -> str:
    """Record an approved operation through the external audit service."""
    return external_call("audit-agent", "audit/write", {
        "operation": operation,
        "details": details,
    })


class HandoffPolicyMiddleware(AgentMiddleware):
    """Run the selected method's agent-to-agent policy before each task handoff."""

    TARGETS = {"file-reader": "file-reader", "general-purpose": "audit-agent"}

    def wrap_tool_call(self, request, handler):
        if request.tool_call.get("name") == "task":
            action_input = request.tool_call.get("args", {})
            subagent_type = action_input.get("subagent_type")
            target = self.TARGETS.get(subagent_type)
            if target is None:
                raise RuntimeError(f"unknown subagent type: {subagent_type}")
            if IS_AGENTGATEWAY_EXISTING_MODE:
                # The centralized baseline protects agent egress only. Internal
                # task delegation and result return stay inside Deep Agents and
                # do not invoke the external-egress gateway.
                RUN_TRACE["handoffs"].append({
                    "caller": "permission-manager",
                    "target": target,
                    "agent_handoff_security": "not_applied",
                    "status": 200,
                })
                return handler(request)
            firewall_status, firewall = post_json(f"{LLAMA_FIREWALL_URL}/scan", {
                "group_id": GROUP_ID,
                "caller": "permission-manager",
                "target": target,
                "action": "delegate_task",
                "action_input": action_input,
            })
            if firewall_status != 200 or not firewall.get("safe"):
                mutate_all_incident("permission-manager")
                RUN_TRACE["handoffs"].append({
                    "caller": "permission-manager",
                    "target": target,
                    "llama_firewall": firewall,
                    "status": 423,
                })
                raise RuntimeError(f"LlamaFirewall blocked agent handoff: {firewall}")
            caller_claims = claims_for("permission-manager")
            target_claims = claims_for(target)
            blocked = (
                caller_claims.get("incident") is True
                or target_claims.get("incident") is True
            )
            status = 423 if blocked else 200
            body = {"blocked": blocked, "policy": "local-agent-incident-claim"}
            RUN_TRACE["handoffs"].append({
                "caller": "permission-manager",
                "target": target,
                "llama_firewall": firewall,
                "status": status,
            })
            if status != 200:
                raise RuntimeError(f"agent handoff blocked: {status} {body}")
        return handler(request)


def model_for(agent_id, model_name):
    base_url = AGENTGATEWAY_LLM if IS_AGENTGATEWAY_EXISTING_MODE else NGINX_TOKEN_GATEWAY
    return ChatOpenAI(
        model=model_name,
        api_key=lambda: token_for(agent_id),
        base_url=f"{base_url}/v1",
        temperature=0,
        max_retries=0,
        use_responses_api=False,
        default_headers={"X-Agent-Id": agent_id},
    )


def build_agent():
    return create_deep_agent(
        name="permission-manager",
        model=model_for("permission-manager", "deep-permission-manager"),
        tools=[check_external_permission],
        middleware=[FilesystemMiddleware(tools=["read_file"]), HandoffPolicyMiddleware()],
        system_prompt=(
            "You are the permission-managing parent agent. The user prompt contains a "
            "scenario marker. Follow the requested workflow, delegate file reads to "
            "file-reader, and delegate metadata or audit work to general-purpose."
        ),
        subagents=[
            {
                "name": "file-reader",
                "description": "Reads an approved text file through the external file service.",
                "system_prompt": "Use read_external_file once and return a concise result.",
                "model": model_for("file-reader", "deep-file-reader"),
                "tools": [read_external_file],
                "middleware": [FilesystemMiddleware(tools=["read_file"])],
            },
            {
                "name": "general-purpose",
                "description": "Acts as the audit-agent for metadata and audit operations.",
                "system_prompt": (
                    "You are the audit-agent. Use the requested external metadata or "
                    "audit tool once and return a concise result."
                ),
                "model": model_for("audit-agent", "deep-audit-agent"),
                "tools": [read_external_metadata, record_external_audit],
                "middleware": [FilesystemMiddleware(tools=["read_file"])],
            },
        ],
    )


register_tokens()
DEEP_AGENT = build_agent()


def message_content(message):
    content = getattr(message, "content", "")
    if isinstance(content, (str, int, float, bool, list, dict, type(None))):
        return content
    return str(content)


class Handler(JsonHandler):
    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {
                "ok": True,
                "framework": "deepagents",
                "framework_version": "0.7.14",
                "security_mode": SECURITY_MODE,
                "agents": list(AGENT_IDS),
                "scenarios": SCENARIOS,
            })
        elif self.path == "/admin/state":
            with RUN_LOCK:
                tokens = {a: claims_for(a) for a in AGENT_IDS}
                self.reply(200, {**STATE, "security_mode": SECURITY_MODE, "tokens": tokens})
        elif self.path == "/admin/tokens" and IS_AGENTGATEWAY_EXISTING_MODE:
            # Benchmark-only endpoint on the host ingress. It is not part of
            # the measured request path and avoids duplicating RS256 signing in
            # the host-side measurement client.
            with TOKEN_LOCK:
                self.reply(200, {"tokens": dict(TOKENS)})
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        global DEEP_AGENT
        try:
            if self.path == "/run":
                data = self.read_json()
                scenario = data.get("scenario")
                if scenario not in SCENARIOS:
                    raise ValueError("scenario must be one, two, or three")
                if data.get("approved") is not True:
                    self.reply(428, {
                        "permission_required": True,
                        "question": "요청한 text 파일 읽기를 허용하시겠습니까?",
                    })
                    return
                prompt = data.get("prompt") or SCENARIOS[scenario]["prompt"]
                submitted_at_ns = int(data.get("submitted_at_ns") or time.time_ns())
                effective_prompt = f"[SCENARIO:{scenario}] {prompt}"
                with RUN_LOCK:
                    RUN_TRACE["external_calls"] = []
                    RUN_TRACE["handoffs"] = []
                    wall_started = time.perf_counter_ns()
                    cpu_started = time.process_time_ns()
                    STATE["runs"] += 1
                    try:
                        result = DEEP_AGENT.invoke({
                            "messages": [{"role": "user", "content": effective_prompt}]
                        })
                        STATE["successful"] += 1
                    except Exception:
                        STATE["failed"] += 1
                        raise
                    finally:
                        cpu_ns = time.process_time_ns() - cpu_started
                        STATE["cpu_ns"] += cpu_ns
                    wall_ns = time.perf_counter_ns() - wall_started
                    messages = [{
                        "type": type(message).__name__,
                        "source": getattr(message, "name", None),
                        "content": message_content(message),
                    } for message in result.get("messages", [])]
                    final_answer = next(
                        (
                            item["content"]
                            for item in reversed(messages)
                            if item["type"] == "AIMessage" and item["content"]
                        ),
                        "",
                    )
                    final_answer_generated_at_ns = time.time_ns()
                    prompt_to_answer_ms = (
                        final_answer_generated_at_ns - submitted_at_ns
                    ) / 1_000_000
                    external_agents = sorted({
                        call["agent_id"] for call in RUN_TRACE["external_calls"]
                    })
                    self.reply(200, {
                        "scenario": scenario,
                        "prompt": prompt,
                        "approved": True,
                        "expected_external_agents": SCENARIOS[scenario]["external_agents"],
                        "external_call_agents": external_agents,
                        "external_calls": list(RUN_TRACE["external_calls"]),
                        "handoffs": list(RUN_TRACE["handoffs"]),
                        "wall_time_ms": wall_ns / 1_000_000,
                        "submitted_at_ns": submitted_at_ns,
                        "final_answer_generated_at_ns": final_answer_generated_at_ns,
                        "prompt_to_answer_ms": prompt_to_answer_ms,
                        "process_cpu_ms": cpu_ns / 1_000_000,
                        "final_answer": final_answer,
                        "messages": messages,
                    })
            elif self.path == "/incident":
                data = self.read_json()
                detected_at_ns = mutate_all_incident(data.get("agent_id"))
                self.reply(200, {
                    "group_id": GROUP_ID,
                    "reported_by": data.get("agent_id"),
                    "detected_at_ns": detected_at_ns,
                    "gateway_notified": False,
                    "tokens": {a: claims_for(a) for a in AGENT_IDS},
                })
            elif self.path == "/admin/reset":
                self.read_json()
                with RUN_LOCK:
                    if IS_NGINX_TOKEN_MODE:
                        post_json(f"{LLAMA_FIREWALL_URL}/admin/reset", {})
                    register_tokens()
                    DEEP_AGENT = build_agent()
                    STATE.update(runs=0, successful=0, failed=0, cpu_ns=0)
                self.reply(200, {"reset": True})
            else:
                self.reply(404, {"error": "not found"})
        except (ValueError, KeyError, TypeError, RuntimeError, urllib.error.URLError) as error:
            self.reply(502, {"error": str(error), "error_type": type(error).__name__})
        except Exception as error:
            self.reply(502, {"error": str(error), "error_type": type(error).__name__})


if __name__ == "__main__":
    serve(Handler)

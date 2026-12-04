"""LlamaFirewall의 작업 위임 검사와 Nginx+njs의 incident 확인을 적용한 제안 방식의 벤치마크."""

import argparse
import base64
import http.client as http_client
import json
import statistics
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


IMAGE = "owasp/modsecurity-crs:nginx@sha256:941c045ca601c4eb5b77863832be7b1e226c27687554767e7bb3f3f8c2442d05"
SCENARIOS = {
    "one": {"external_agent_count": 1, "expected_agents": ["file-reader"]},
    "two": {"external_agent_count": 2, "expected_agents": ["audit-agent", "file-reader"]},
    "three": {
        "external_agent_count": 3,
        "expected_agents": ["audit-agent", "file-reader", "permission-manager"],
    },
}
METHODS = {
    "proposed_incident": {
        "label": "제안 방식(Nginx+incident 확인)",
        "agent_base": "http://127.0.0.1:8120",
        "gateway_base": "http://127.0.0.1:8123",
        "agent_service": "deep-agent-nginx-proposed",
        "gateway_service": "nginx-token-gateway",
        "services": (
            "deep-agent-nginx-proposed", "nginx-token-gateway",
            "llama-firewall", "deep-llm", "deep-external",
        ),
        "expected_mode": "nginx-token",
    },
}


def http(base, method, path, payload=None, headers=None, timeout=60):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        base + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    try:
        return status, json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return status, {"raw": raw.decode("utf-8", "replace")}


class ResourceProbe:
    """Read cgroup counters without counting a new exec process after the run."""

    SCRIPT = (
        "awk '$1 == \"usage_usec\" {print \"BEFORE \" $2}' /sys/fs/cgroup/cpu.stat; "
        "echo READY; read marker; "
        "awk '$1 == \"usage_usec\" {print \"AFTER \" $2}' /sys/fs/cgroup/cpu.stat; "
        "awk '{print \"MEMORY \" $1}' /sys/fs/cgroup/memory.current; echo DONE"
    )

    def __init__(self, service):
        self.service = service
        self.process = subprocess.Popen(
            ["docker", "compose", "exec", "-T", service, "sh", "-lc", self.SCRIPT],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        line = self.process.stdout.readline().strip()
        if not line.startswith("BEFORE "):
            raise RuntimeError(f"resource probe failed for {service}: {line}")
        self.before_cpu = int(line.split()[1])
        if self.process.stdout.readline().strip() != "READY":
            raise RuntimeError(f"resource probe was not ready for {service}")

    def finish(self):
        self.process.stdin.write("go\n")
        self.process.stdin.flush()
        after_line = self.process.stdout.readline().strip()
        memory_line = self.process.stdout.readline().strip()
        done_line = self.process.stdout.readline().strip()
        self.process.wait(timeout=10)
        if (
            not after_line.startswith("AFTER ")
            or not memory_line.startswith("MEMORY ")
            or done_line != "DONE"
        ):
            raise RuntimeError(f"invalid resource probe output for {self.service}")
        return {
            "cpu_delta_usec": int(after_line.split()[1]) - self.before_cpu,
            "memory_bytes": int(memory_line.split()[1]),
        }


def start_probes(services):
    return {service: ResourceProbe(service) for service in services}


def finish_probes(probes):
    return {service: probe.finish() for service, probe in probes.items()}


def mean_sd(values):
    return {
        "mean": statistics.mean(values),
        "sd": statistics.stdev(values) if len(values) > 1 else 0.0,
    }


def unsigned_token(incident):
    def part(value):
        return base64.urlsafe_b64encode(
            json.dumps(value, separators=(",", ":")).encode()
        ).rstrip(b"=").decode("ascii")
    return f"{part({'alg': 'none', 'typ': 'JWT'})}.{part({'incident': incident})}.ignored"


def wait_ready(method):
    spec = METHODS[method]
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            status, health = http(spec["agent_base"], "GET", "/health", timeout=2)
            gateway_status, _ = http(spec["gateway_base"], "GET", "/health", timeout=2)
            if (
                status == 200
                and health.get("security_mode") == spec["expected_mode"]
                and gateway_status == 200
            ):
                return
        except (urllib.error.URLError, TimeoutError, ConnectionError, http_client.HTTPException):
            pass
        time.sleep(0.25)
    raise RuntimeError(f"{method} did not become ready")


def restart_method(method):
    spec = METHODS[method]
    subprocess.check_call(
        ["docker", "compose", "restart", spec["gateway_service"], spec["agent_service"]],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    wait_ready(method)


def run_once(method, scenario):
    spec = METHODS[method]
    started_ns = time.perf_counter_ns()
    status, body = http(spec["agent_base"], "POST", "/run", {
        "scenario": scenario,
        "approved": True,
        "submitted_at_ns": time.time_ns(),
    })
    elapsed_ms = (time.perf_counter_ns() - started_ns) / 1_000_000
    if status != 200:
        raise RuntimeError(f"{method}/{scenario} failed: {status} {body}")
    actual = sorted(body.get("external_call_agents", []))
    expected = SCENARIOS[scenario]["expected_agents"]
    if actual != expected:
        raise RuntimeError(f"{method}/{scenario} called {actual}, expected {expected}")
    return elapsed_ms, body


def benchmark(method, scenario, batches, requests_per_batch, warmups):
    spec = METHODS[method]
    for _ in range(warmups):
        run_once(method, scenario)

    latencies = []
    cpu_samples = []
    memory_samples = []
    gateway_cpu_samples = []
    gateway_memory_samples = []
    sample = None
    for _ in range(batches):
        http(spec["agent_base"], "POST", "/admin/reset", {})
        probes = start_probes(spec["services"])
        for _ in range(requests_per_batch):
            latency, sample = run_once(method, scenario)
            latencies.append(latency)
        measured = finish_probes(probes)
        cpu_samples.append(
            sum(item["cpu_delta_usec"] for item in measured.values())
            / 1000 / requests_per_batch
        )
        gateway_cpu_samples.append(
            measured[spec["gateway_service"]]["cpu_delta_usec"]
            / 1000 / requests_per_batch
        )
        memory_samples.append(
            sum(item["memory_bytes"] for item in measured.values()) / (1024 * 1024)
        )
        gateway_memory_samples.append(
            measured[spec["gateway_service"]]["memory_bytes"] / (1024 * 1024)
        )

    return {
        **SCENARIOS[scenario],
        "runs": batches * requests_per_batch,
        "latency_ms": mean_sd(latencies),
        "pipeline_cpu_ms_per_request": mean_sd(cpu_samples),
        "pipeline_memory_mib": mean_sd(memory_samples),
        "gateway_cpu_ms_per_request": mean_sd(gateway_cpu_samples),
        "gateway_memory_mib": mean_sd(gateway_memory_samples),
        "raw": {
            "latency_ms": latencies,
            "pipeline_cpu_ms_per_request_by_batch": cpu_samples,
            "pipeline_memory_mib_by_batch": memory_samples,
            "gateway_cpu_ms_per_request_by_batch": gateway_cpu_samples,
            "gateway_memory_mib_by_batch": gateway_memory_samples,
        },
        "sample_flow": {
            "external_calls": sample["external_calls"],
            "handoffs": sample["handoffs"],
            "final_answer": sample["final_answer"],
        },
    }


def validate_gateways():
    false_status, _ = http(
        METHODS["proposed_incident"]["gateway_base"],
        "POST", "/external/file/read", {"path": "/shared/sample.txt"},
        headers={"Authorization": f"Bearer {unsigned_token(False)}"},
    )
    true_status, _ = http(
        METHODS["proposed_incident"]["gateway_base"],
        "POST", "/external/file/read", {"path": "/shared/sample.txt"},
        headers={"Authorization": f"Bearer {unsigned_token(True)}"},
    )
    if (false_status, true_status) != (200, 423):
        raise RuntimeError(
            f"gateway validation failed: false={false_status}, true={true_status}"
        )
    return {
        "proposed_incident_false_status": false_status,
        "proposed_incident_true_status": true_status,
    }


def aggregate(method_result):
    items = [method_result["scenarios"][name] for name in ("one", "two", "three")]
    metrics = (
        "latency_ms",
        "pipeline_cpu_ms_per_request",
        "pipeline_memory_mib",
        "gateway_cpu_ms_per_request",
        "gateway_memory_mib",
    )
    return {
        "mean_across_scenarios": {
            metric: statistics.mean(item[metric]["mean"] for item in items)
            for metric in metrics
        },
        "sd_across_scenario_means": {
            metric: statistics.stdev(item[metric]["mean"] for item in items)
            for metric in metrics
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--batches", type=int, default=5)
    parser.add_argument("--requests-per-batch", type=int, default=10)
    parser.add_argument("--warmups", type=int, default=2)
    # The published proposed-method numbers are in
    # results/nginx-waf-vs-incident-final.json; a new run writes elsewhere.
    parser.add_argument("--output", default="results/nginx-incident-proposed.json")
    args = parser.parse_args()

    for method in METHODS:
        wait_ready(method)
    result = {
        "framework": "Deep Agents 0.7.14",
        "gateway_image": IMAGE,
        "nginx_version": "1.30.5",
        "proposed_method": {
            "gateway_policy": "in-process njs incident claim check only",
            "signature_validation": False,
            "request_body_analysis": False,
            "agent_handoff_security": "LlamaFirewall 1.0.3 + local incident mutation/check",
        },
        "scope": {
            "gateway_included": ["agent-to-LLM", "LLM-to-agent", "agent-to-external", "external-to-agent"],
            "gateway_excluded": ["user-to-agent", "agent-to-agent task handoff"],
        },
        "measurement": {
            "batches": args.batches,
            "requests_per_batch": args.requests_per_batch,
            "warmups": args.warmups,
            "concurrency": 1,
            "latency_boundary": "immediately before user HTTP request until final HTTP response is fully received and parsed",
        },
        "gateway_validation": validate_gateways(),
        "methods": {},
    }
    for method in METHODS:
        method_result = {"label": METHODS[method]["label"], "scenarios": {}}
        for scenario in ("one", "two", "three"):
            restart_method(method)
            method_result["scenarios"][scenario] = benchmark(
                method, scenario, args.batches, args.requests_per_batch, args.warmups
            )
        method_result.update(aggregate(method_result))
        result["methods"][method] = method_result

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "proposed": result["methods"]["proposed_incident"]["mean_across_scenarios"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

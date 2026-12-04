# 멀티에이전트 게이트웨이 통신 통제 실험

CISC 2026 발표 연구 **「멀티 에이전트 시스템의 보안 위협 확산 방지를 위한 게이트웨이 통신 통제 기법」**의 실험 코드입니다.

멀티에이전트 시스템에서 한 에이전트의 이상 상태가 외부 서비스로 확산되는 것을 막기 위해, 내부 검사 결과를 토큰의 `incident` 값에 기록하고 게이트웨이가 그 값을 확인해 외부 요청을 차단하는 방식을 구현했습니다. 게이트웨이가 인증, 접근 제어, LLM 가드레일을 수행하는 기존 구성과 비교해 전체 처리시간과 자원 사용량을 측정했습니다.

## 실험 구조

Deep Agents 기반의 Permission Manager가 File Reader와 Audit Agent에 작업을 위임합니다. 내부 작업 위임은 에이전트 앱에서 처리하며, 모의 LLM과 외부 업무 API를 호출하는 HTTP 요청은 게이트웨이를 경유합니다.

```text
사용자 요청 → Permission Manager
                 ├─ 작업 위임 → File Reader
                 └─ 작업 위임 → Audit Agent

각 에이전트의 LLM·외부 업무 API 요청
    → 게이트웨이 → 모의 LLM 또는 모의 외부 API
```

| 구분 | 기존 방식 | 제안 방식 |
| --- | --- | --- |
| 게이트웨이 | agentgateway 1.5.0 | Nginx 1.30.5 + njs |
| 에이전트 간 작업 위임 | 별도 보안 검사 없이 위임 | LlamaFirewall RegexScanner로 위임 요청 검사 |
| 게이트웨이 정책 | JWT 인증, CEL 기반 접근 제어, LLM 가드레일 등 | 요청 토큰의 `incident` 값을 확인해 이상 상태면 HTTP `423`으로 차단 |

두 구성은 동일한 모의 LLM과 외부 업무 API를 사용합니다. 모의 LLM은 시나리오, 에이전트 역할, 이전 도구 호출 기록에 따라 다음 도구 호출이나 최종 답변을 반환합니다. 모의 외부 API는 파일 조회, 메타데이터 조회, 권한 확인, 감사 기록 응답을 제공해 같은 업무 흐름을 반복할 수 있도록 구성했습니다.

## 실험 시나리오

| 시나리오 | 외부 업무 API를 호출하는 에이전트 | 작업 흐름 |
| --- | --- | --- |
| `one` | File Reader | 파일 내용 조회 |
| `two` | File Reader, Audit Agent | 파일 조회 → 메타데이터 조회 |
| `three` | Permission Manager, File Reader, Audit Agent | 권한 확인 → 파일 조회 → 감사 기록 |

## 측정 결과

각 방식에서 시나리오별 정상 요청을 10건씩 5회, 총 50건 순차 처리했습니다. 처리시간은 벤치마크가 요청을 보내기 직전부터 최종 응답을 수신하고 파싱할 때까지입니다. CPU 시간은 요청 묶음 처리 전후의 누적값 차이를 요청 수로 나눴고, 메모리는 요청 묶음 처리 직후의 점유량을 기록했습니다.

아래 표는 논문 **그림 3**의 종합 측정 결과와 표시 자릿수를 따릅니다.

| 지표 | 기존 방식 | 제안 방식 | 감소율 |
| --- | ---: | ---: | ---: |
| 전체 처리시간 (ms) | 51.06 | 48.18 | 5.7% |
| 전체 CPU (ms/요청) | 38.35 | 36.57 | 4.7% |
| 전체 메모리 (MiB) | 223.13 | 186.13 | 16.6% |
| 게이트웨이 CPU (ms/요청) | 6.27 | 2.36 | 62.4% |
| 게이트웨이 메모리 (MiB) | 53.26 | 4.12 | 92.3% |

논문 **3.3절**에 기재된 감소율은 다음과 같습니다. 전체 처리시간 **5.65%**, 전체 CPU **4.66%**, 전체 메모리 **16.58%**, 게이트웨이 CPU **62.39%**, 게이트웨이 메모리 **92.26%**.

게이트웨이 자원은 기존 방식에서 agentgateway 프로세스 단위로, 제안 방식에서 Nginx 컨테이너 단위로 수집했습니다. 두 방식의 게이트웨이 제품과 검사 범위에도 차이가 있으므로, 감소율은 모의 LLM 환경에서 **두 실험 구성 전체를 비교한 결과**로 해석합니다.

## 주요 코드

| 파일 | 역할 |
| --- | --- |
| [`deep_agents_app/app.py`](deep_agents_app/app.py) | 계층형 에이전트 구성, 시나리오 정의, 역할별 도구 연결과 내부 위임 처리 |
| [`deep_llm_mock/app.py`](deep_llm_mock/app.py) | 시나리오별 도구 호출 흐름을 재현하는 OpenAI API 호환 모의 LLM |
| [`deep_external/app.py`](deep_external/app.py) | 파일·메타데이터·권한·감사 API를 제공하는 모의 HTTP 서버 |
| [`harness/proxy.py`](harness/proxy.py) | 호스트의 벤치마크 요청을 에이전트 앱으로 전달하는 프록시 |
| [`agentgateway/existing-maximal.yaml`](agentgateway/existing-maximal.yaml) | 기존 방식의 JWT 인증, 접근 제어, LLM 가드레일 설정 |
| [`llama_firewall_service/`](llama_firewall_service/) · [`nginx_gateway/`](nginx_gateway/) | 제안 방식의 내부 위임 검사와 `incident` 기반 외부 통신 차단 |
| [`compose.yaml`](compose.yaml) | 두 실험 구성의 컨테이너와 네트워크 정의 |
| [`bench_agentgateway_existing.py`](bench_agentgateway_existing.py) · [`bench_nginx_comparison.py`](bench_nginx_comparison.py) | 시나리오 반복 실행, 실제 호출자 검증, 지표 수집과 JSON 저장 |

## 로컬 실행

Docker Compose와 Python이 필요합니다. LLM 응답은 로컬 모의 서버가 제공합니다.

현재 Docker 구성에서 실행 전에 준비할 파일은 다음과 같습니다.

- `vendor/deepagents-linux-0.7.14/`는 `Dockerfile.deepagents`가 빌드할 때 사용하는 Python 설치 파일입니다. 현재 Git에 포함되어 있지 않습니다.
- `agentgateway/jwt-private.pem`과 `agentgateway/jwks.json`은 기존 방식에서 사용하는 실험용 RSA 개인키와 대응하는 공개키 설정입니다. 로컬에서 생성하며, 공개 JWKS의 `kid`는 앱에 정의된 `cisc-rs256`과 일치해야 합니다.

위 파일을 준비한 뒤 저장소 루트에서 실행합니다.

```bash
docker compose up -d --build
python bench_agentgateway_existing.py --output results/rerun-existing.json
python bench_nginx_comparison.py --output results/rerun-proposed.json
```

제안 방식의 Nginx 설정은 격리된 로컬 환경에서 `incident` 확인 비용을 측정하기 위한 실험 구성입니다. 이 구성에서는 JWT 서명 검증을 적용하지 않습니다.

## Agentic Coding 과정

Codex에 계층형 에이전트 구성, 모의 서비스 구현, 게이트웨이 설정, 반복 측정 작업을 나누어 요청했습니다. 게이트웨이가 별도 보안 서비스를 호출하는 설계가 제안됐을 때는 정책 실행 위치와 서비스 간 HTTP 왕복이 측정에 영향을 준다는 점을 짚었습니다. 이에 차단 판정을 게이트웨이 내부에서 수행하도록 요구사항을 구체화했습니다.

측정 단계에서는 타이머의 시작·종료 지점과 시나리오별 실제 호출자를 확인하는 코드를 검토했습니다. 이를 바탕으로 각 수치가 어떤 실행 조건에서 나왔고 어디까지 해석할 수 있는지 정리했습니다.

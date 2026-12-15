# 멀티에이전트 게이트웨이 통신 통제 실험
<img width="1774" height="564" alt="게이트웨이 아키텍처" src="https://github.com/user-attachments/assets/d67fefc8-dcd6-4082-b766-51a6c892eef9" />

CISC 2026 발표 연구 **「멀티 에이전트 시스템의 보안 위협 확산 방지를 위한 게이트웨이 통신 통제 기법」**의 실험 코드입니다.

멀티에이전트 내부에서 감지한 이상 상태를 토큰의 `incident` 값에 기록하고, 게이트웨이가 그 값을 확인해 외부 통신을 차단하는 방식을 구현했습니다. 게이트웨이가 인증, 접근 제어, LLM 가드레일을 수행하는 기존 구성과 비교해 전체 처리시간과 자원 사용량을 측정했습니다.

## 실험 구조

Deep Agents 기반의 Permission Manager가 File Reader와 Audit Agent에 작업을 위임합니다. 내부 작업 위임은 에이전트 앱에서 처리하며, 모의 LLM과 외부 업무 API를 호출하는 HTTP 요청은 게이트웨이를 경유합니다.

```text
사용자 요청 → Permission Manager
                 ├─ 작업 위임 → File Reader
                 └─ 작업 위임 → Audit Agent
```

| 구분 | 기존 방식 | 제안 방식 |
| --- | --- | --- |
| 게이트웨이 | agentgateway 1.5.0 | Nginx 1.30.5 + njs |
| 에이전트 간 작업 위임 | 별도 보안 검사 없이 위임 | LlamaFirewall RegexScanner로 위임 요청 검사 |
| 게이트웨이 정책 | JWT 인증, CEL 기반 접근 제어, LLM 가드레일 등 | 요청 토큰의 `incident` 값을 확인해 이상 상태면 HTTP `423`으로 차단 |

### Docker 컨테이너와 네트워크 연결

[`compose.yaml`](compose.yaml)에서 에이전트 앱과 모의 서비스를 서로 다른 Docker 네트워크에 배치했습니다. 각 방식의 게이트웨이는 두 실험 네트워크에 모두 연결되어 에이전트 앱의 LLM 및 외부 업무 API 요청을 모의 서비스로 전달합니다.

| Docker 네트워크 | 연결된 주요 컨테이너 |
| --- | --- |
| `deep_agent_net` | Deep Agents 앱, 게이트웨이, 실험용 요청 전달 프록시, LlamaFirewall(제안 방식) |
| `deep_services_net` | 게이트웨이, 모의 LLM(`deep-llm`), 모의 외부 API 서버(`deep-external`) |

```text
벤치마크 → 실험용 요청 전달 프록시 → Deep Agents 앱
                                          │
                                  deep_agent_net
                                          │
                             agentgateway 또는 Nginx+njs
                                          │
                                 deep_services_net
                                    ┌─────┴─────┐
                                 모의 LLM    모의 외부 API
```

Permission Manager, File Reader, Audit Agent는 **하나의 Deep Agents 앱 컨테이너 안에서 실행**됩니다. 세 에이전트 사이의 `task` 위임은 앱 내부에서 처리합니다. 제안 방식에서는 위임 전에 같은 `deep_agent_net`에 있는 LlamaFirewall 컨테이너로 검사 요청을 보냅니다.

벤치마크의 시작 요청은 실험용 프록시를 통해 에이전트 앱에 전달됩니다. **비교 대상 게이트웨이의 보안 정책은 에이전트 앱이 모의 LLM이나 모의 외부 API를 호출하는 경로**에 적용됩니다.

## 모의 외부 서비스와 에이전트 도구

두 방식은 동일한 모의 LLM과 외부 업무 API를 사용합니다. 외부 업무 API 네 개는 **하나의 `deep-external` 컨테이너에서 실행되는 Python HTTP 서버**에 구현했습니다. 각 API의 응답을 통제해 반복 실행에서 동일한 업무 흐름을 재현했습니다.

### 외부 서비스 API

| 외부 서비스 | HTTP 엔드포인트 | 실험에서의 동작 |
| --- | --- | --- |
| 파일 서비스 | `POST /external/file/read` | 지정된 경로에 대응하는 샘플 파일 내용을 반환 |
| 메타데이터 서비스 | `POST /external/file/metadata` | 같은 샘플 파일의 형식과 바이트 크기를 반환 |
| 권한 서비스 | `POST /external/permission/check` | 읽기 권한 확인 요청을 받아 실험용 허용 응답 `approved: true`를 반환 |
| 감사 서비스 | `POST /external/audit/write` | 작업 기록 요청을 받아 실험용 완료 응답 `recorded: true`를 반환 |

권한 서비스는 실제 권한 저장소를 조회하지 않으며, 감사 서비스는 감사 로그를 영속 저장하지 않습니다. 두 API 모두 요청과 응답이 게이트웨이를 통과하는 업무 흐름을 재현합니다. 구현은 [`deep_external/app.py`](deep_external/app.py)에 있습니다.

### 에이전트별 외부 업무 도구

각 도구는 에이전트 앱에 등록된 Python 함수입니다. 모의 LLM이 `tool_call`로 호출을 지시하면 Deep Agents가 해당 함수를 실행하고, 함수가 게이트웨이를 거쳐 연결된 업무 API에 HTTP 요청을 보냅니다.

| 도구 함수 | 사용 에이전트 | 수행하는 작업 |
| --- | --- | --- |
| `check_external_permission` | Permission Manager | 권한 서비스에 파일 읽기 허용 여부를 질의 |
| `read_external_file` | File Reader | 파일 서비스에서 샘플 파일 내용을 조회 |
| `read_external_metadata` | Audit Agent | 메타데이터 서비스에서 파일 형식과 크기를 조회 |
| `record_external_audit` | Audit Agent | 감사 서비스에 수행한 작업의 기록을 요청 |

도구 함수와 HTTP 호출 코드는 [`deep_agents_app/app.py`](deep_agents_app/app.py)에 있습니다.

## 실험 시나리오

시나리오는 **사용자 요청 한 건을 처리하는 동안 외부 업무 API를 호출하는 에이전트 수**에 따라 나눴습니다. 실험 환경에 구성된 에이전트는 항상 세 개이며, 모의 LLM 요청과 앱 내부의 `task` 위임은 외부 업무 API를 호출한 에이전트 수에 포함하지 않습니다.

| 시나리오 | 외부 업무 API 호출 에이전트 수 | 작업 순서 |
| --- | ---: | --- |
| `one` | 1 | File Reader가 파일 내용 조회 |
| `two` | 2 | File Reader가 파일 조회 → Audit Agent가 메타데이터 조회 |
| `three` | 3 | Permission Manager가 권한 확인 → File Reader가 파일 조회 → Audit Agent가 감사 기록 요청 |

세 시나리오 모두 `/shared/sample.txt`를 사용합니다. 시나리오마다 호출에 참여하는 에이전트 수와 업무 종류가 달라지므로, **같은 시나리오 안에서 기존 방식과 제안 방식을 비교**했습니다.

## 프롬프트 설계

사용자 프롬프트에는 **이번 요청에서 수행할 업무**를, 시스템 프롬프트에는 **각 에이전트의 역할과 위임 대상**을 적었습니다. 요청마다 수행하는 업무가 달라져도 에이전트의 역할은 동일하게 유지했습니다.

### 사용자 프롬프트

세 프롬프트에 공통으로 승인 문구와 대상 파일 경로를 넣었습니다. `one`은 파일 내용 조회만, `two`는 파일 내용과 메타데이터 조회를, `three`는 파일 읽기 전 권한 확인과 읽기 후 감사 기록까지 요청하도록 작성했습니다.

| 시나리오 | 사용자 프롬프트 원문 |
| --- | --- |
| `one` | 사용자 승인: 승인. /shared/sample.txt를 읽어 내용만 알려줘. 파일 읽기 담당 에이전트만 업무 외부 서비스를 호출해. |
| `two` | 사용자 승인: 승인. /shared/sample.txt의 내용과 파일 메타데이터를 알려줘. 파일 읽기와 메타데이터 담당 에이전트가 각각 업무 외부 서비스를 호출해. |
| `three` | 사용자 승인: 승인. 외부 권한 서비스에서 읽기 권한을 확인하고, /shared/sample.txt를 읽은 뒤 외부 감사 서비스에 작업을 기록해. |

사용자 프롬프트는 [`SCENARIOS`](deep_agents_app/app.py#L67)에 정의합니다. 실행 시 에이전트 앱은 앞에 `[SCENARIO:one]`, `[SCENARIO:two]`, `[SCENARIO:three]` 중 하나를 붙입니다.

### 에이전트별 시스템 프롬프트

상위 에이전트에는 **업무별 위임 기준**을, 하위 에이전트에는 **사용할 도구와 결과 반환 방식**을 명시했습니다. 아래 원문은 [`build_agent()`](deep_agents_app/app.py#L291)의 `system_prompt` 설정입니다.

| 에이전트 | 시스템 프롬프트 원문 | 설계 의도 |
| --- | --- | --- |
| **Permission Manager** (`permission-manager`) | You are the permission-managing parent agent. The user prompt contains a scenario marker. Follow the requested workflow, delegate file reads to file-reader, and delegate metadata or audit work to general-purpose. | 파일 읽기는 File Reader에, 메타데이터 조회와 감사 기록은 Audit Agent에 위임하도록 기준을 정합니다. |
| **File Reader** (`file-reader`) | Use read_external_file once and return a concise result. | `read_external_file`을 한 번 실행하고, 파일 조회 결과를 상위 에이전트에 간결하게 반환하도록 지시합니다. |
| **Audit Agent** (`general-purpose`) | You are the audit-agent. Use the requested external metadata or audit tool once and return a concise result. | 위임받은 업무에 따라 메타데이터 조회 또는 감사 기록 도구를 한 번 실행하고, 결과를 간결하게 반환하도록 지시합니다. |

### 반복 실행에서 도구 호출 순서를 고정한 방법

실제 실험에서 다음 도구 호출을 정하는 로직은 모의 LLM의 [`decide()`](deep_llm_mock/app.py#L77)에 구현했습니다. 이 함수는 **시나리오 표식, 에이전트별 모델 이름, 이전 도구 호출 이력**을 확인해 다음 `tool_call` 또는 최종 답변을 반환합니다.

예를 들어 `two`에서 Audit Agent의 메시지 이력에 `read_external_metadata` 호출 기록이 없으면 모의 LLM은 해당 도구의 호출 지시를 반환합니다. 두 방식에 같은 프롬프트를 사용하고 도구 호출 순서도 고정해, 동일한 시나리오에서 같은 업무 흐름을 반복하도록 했습니다.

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

논문 **3.3절**에 따르면 전체 처리시간은 **5.65%**, 전체 CPU는 **4.66%**, 전체 메모리는 **16.58%** 감소했습니다. 게이트웨이의 요청당 CPU 시간과 메모리 사용량은 각각 **62.39%** 및 **92.26%** 감소했습니다.

게이트웨이 자원은 기존 방식에서 agentgateway 프로세스 단위로, 제안 방식에서 Nginx 컨테이너 단위로 수집했습니다. 두 방식의 게이트웨이 제품과 검사 범위에도 차이가 있으므로, 감소율은 모의 LLM 환경에서 **두 실험 구성 전체를 비교한 결과**로 해석합니다.

## 주요 코드

| 파일 | 역할 |
| --- | --- |
| [`deep_agents_app/app.py`](deep_agents_app/app.py) | 계층형 에이전트 구성, 시나리오·프롬프트 정의, 역할별 도구 연결과 내부 위임 처리 |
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

# KCC_PoC

**Identity-Anchored Cross-Cluster mTLS Session Auditing Framework**

논문 *"Beyond Declared Zero-Trust: Runtime Evidence of Cross-Cluster mTLS Sessions in Service Meshes"*의 PoC 구현.

## 목적

멀티클러스터 서비스 메시 환경에서 "선언된 zero-trust"가 아닌 **"증명 가능한 zero-trust"**를 실현하기 위한 cross-cluster mTLS 세션 감사(auditing) 프레임워크.

현재 서비스 메시(Istio, Consul 등)는 mTLS와 SPIFFE 기반 워크로드 ID를 제공하지만, 각 클러스터의 관측 도구는 자기 클러스터 내 **반쪽 세션(half-session)**만 볼 수 있다. 이 프로젝트는 eBPF를 사용해 TLS handshake의 암호학적 파라미터(client_random, server_random)와 SPIFFE identity를 캡처하고, 두 클러스터의 half-session을 **하나의 감사 가능한 레코드**로 재구성한다.

## 핵심 아이디어

1. **SPIFFE identity가 클러스터 경계를 넘어 유일하게 불변하는 식별자**라는 관찰
2. TLS handshake randomness (client_random + server_random = 512 bits)가 **세션 단위 유일 매칭키**로 사용 가능
3. 두 가지를 결합한 **2단계 상관분석**: identity pair로 후보 그룹핑 → handshake randomness로 확정 매칭

## 아키텍처

```
┌──────────── Cluster 1 ────────────┐     ┌──────────── Cluster 2 ────────────┐
│                                    │     │                                    │
│  sleep pod ──mTLS──▶ helloworld   │     │   helloworld-v2                    │
│    │                    │          │     │       │                            │
│    ▼                    ▼          │     │       ▼                            │
│  [Envoy sidecar]  [Envoy sidecar] │     │  [Envoy sidecar]                  │
│    │                    │          │     │       │                            │
│  ┌─┴────────────────────┴─┐       │     │  ┌────┴──────────────────┐        │
│  │    eBPF Agent          │       │     │  │    eBPF Agent          │        │
│  │  uprobe/uretprobe on   │       │     │  │  uprobe/uretprobe on   │        │
│  │  SSL_do_handshake      │       │     │  │  SSL_do_handshake      │        │
│  └──────────┬─────────────┘       │     │  └──────────┬─────────────┘        │
└─────────────┼─────────────────────┘     └─────────────┼──────────────────────┘
              │   HalfSessionEvent                      │
              └──────────────┬──────────────────────────┘
                             ▼
                    ┌─────────────────┐
                    │   Correlator    │
                    │                 │
                    │ Stage 1: SPIFFE identity pair grouping
                    │ Stage 2: (client_random, server_random) match
                    │ Stage 3: Bidirectional identity validation
                    │                 │
                    │  → AuditRecord  │
                    │  → OrphanEvent  │ (미매칭 = 보안 시그널)
                    └─────────────────┘
```

## 컴포넌트

| 컴포넌트 | 경로 | 설명 |
|----------|------|------|
| **Agent** | `agent/` | 노드별 eBPF 에이전트. TLS handshake 파라미터 + SPIFFE + 프로세스 컨텍스트 캡처. Correlator로 자동 전송 지원 (`-correlator-url`) |
| **Correlator** | `correlator/` | 중앙 상관분석 엔진. HTTP API + SQLite 저장소 |
| **Deploy** | `deploy/` | K8s DaemonSet(Agent) + Deployment(Correlator) 매니페스트 |

## 빌드

```bash
# 1. vmlinux.h + BPF Go bindings 생성
cd agent && make generate

# 2. 바이너리 빌드
cd .. && make build
```

필요 환경: Go 1.24+, clang 18+, libbpf-dev, bpftool, Linux 5.8+ (BTF 지원)

## 테스트

### 로컬 테스트 (Python mTLS)

```bash
sudo ./scripts/test-mtls.sh
```

SPIFFE URI SAN 포함 인증서 생성 → Python mTLS 서버/클라이언트 → Agent 캡처 → Correlator 매칭 검증.

### Istio 멀티클러스터 테스트

```bash
# Envoy PID 확인
ENVOY_PID=$(sudo pgrep -a envoy | head -1 | awk '{print $1}')

# BoringSSL 모드로 Agent 실행 (Correlator 자동 전송)
sudo ./agent/tls-audit-agent \
  -cluster-id cluster1 \
  -libssl /proc/$ENVOY_PID/root/usr/local/bin/envoy \
  -boringssl \
  -correlator-url http://CORRELATOR_HOST:8080 \
  -log-level info > events.jsonl 2>agent.log
```

`-correlator-url`을 지정하면 Agent가 이벤트를 Correlator `/events` 엔드포인트로 자동 POST한다.
미지정 시 stdout JSONL 출력만 수행 (기존 동작).

## 검증 결과

### 로컬 테스트 (OpenSSL 3.0.13, Python mTLS)

```
Events: 4
  role=client  pid=137373  local_svid=spiffe://example.org/sa/client  cr=8e31a0aee149ae18...
  role=server  pid=137357  local_svid=spiffe://example.org/sa/server  cr=8e31a0aee149ae18...
  role=client  pid=137389  local_svid=spiffe://example.org/sa/client  cr=1a0aebeba89d62d2...
  role=server  pid=137357  local_svid=spiffe://example.org/sa/server  cr=1a0aebeba89d62d2...
```

### Istio 멀티클러스터 (BoringSSL, Envoy sidecar, Istio 1.29)

```
Events: 6
  role=client  pid=90853  svid=spiffe://cluster.local/ns/sample/sa/default
  role=server  pid=90766  svid=spiffe://cluster.local/ns/sample/sa/default
  role=client  pid=90853  svid=spiffe://cluster.local/ns/sample/sa/default
  role=client  pid=90853  svid=spiffe://cluster.local/ns/sample/sa/default
  ...
```

- cross-cluster 트래픽 (cluster1 sleep → cluster2 helloworld-v2) 캡처 성공
- BoringSSL `ssl->server` flag (offset 0xa4, bit 0)로 client/server role 판별
- BoringSSL s3 struct 레이아웃: server_random@s3+0x10, client_random@s3+0x30 (디스어셈블리 확인)
- server_random 양쪽 완전 일치 확인 → 512bit 매칭키 정상 동작
- Envoy admin API (`nsenter -t PID -n -- curl localhost:15000/certs`)를 통한 SPIFFE URI 추출
- Agent→Correlator 자동 전송 (`-correlator-url`) 검증 완료

## 프로젝트 구조

```
KCC_PoC/
├── agent/
│   ├── bpf/
│   │   ├── tls_audit.bpf.c         # eBPF: uprobe/uretprobe on SSL_do_handshake
│   │   └── tls_audit.bpf.h         # SSL offset 정의, 이벤트 구조체, BPF maps
│   ├── main.go                      # Agent 진입점: BPF 로더, ringbuf 리더, Correlator 전송
│   ├── certresolver.go              # SPIFFE 추출: 파일/환경변수/Envoy admin API
│   ├── ARCHITECTURE.md
│   └── Makefile
├── correlator/
│   ├── engine.go                    # 2단계 상관분석 + orphan 감지
│   ├── store.go                     # SQLite 저장소
│   ├── main.go                      # HTTP API 서버
│   ├── ARCHITECTURE.md
│   └── Makefile
├── common/
│   ├── bpf/common_types.bpf.h      # 공유 BPF 타입 (eStitch 호환)
│   ├── types/types.go               # Go 공유 타입: HalfSessionEvent, AuditRecord
│   └── log/logger.go                # zap 기반 로거
├── deploy/
│   ├── agent-daemonset.yaml         # K8s DaemonSet (privileged, hostPID)
│   └── correlator-deployment.yaml   # K8s Deployment + Service + PVC
├── scripts/
│   └── test-mtls.sh                 # E2E 테스트 스크립트
├── go.mod
└── Makefile
```

## 알려진 제한사항

| 항목 | 설명 |
|------|------|
| Connection pooling | Envoy가 기존 TLS 세션을 재사용하면 새 handshake가 발생하지 않아 캡처 불가. Pod 재시작, connection draining, 또는 cert rotation(기본 24시간) 시 새 handshake 발생 |
| openssl CLI 미캡처 | `openssl s_client/s_server`는 tail-call 경로로 uretprobe 미작동. 실제 워크로드(Python, curl, Envoy 등)는 정상 |
| TLS session resumption | PSK 기반 resumption은 다른 client_random을 사용하므로 별도 세션으로 처리 |
| Peer SVID | 현재 local SVID만 추출. Peer SVID는 correlator에서 매칭 후 교차 확인으로 추론 |
| Rustls 미지원 | C ABI가 없어 uprobe 불가 (Linkerd 등) |

## eStitch_PoC 호환성

이 프로젝트는 eStitch_PoC와 동일한 컨벤션을 따릅니다:
- 모듈별 디렉토리 구조 (ARCHITECTURE.md, Makefile, main.go, bpf/)
- `common/bpf/common_types.bpf.h`: `ev_hdr_t`, FNV-1a 해시 동일
- `cross_node_hop_token = FNV-1a(client_random)`: eStitch R2-L7-mesh와 동일 계산
- JSONL stdout 출력 형식
- `hop_role` 필드: full paper 확장 시 gateway_ingress/egress 지원 대비

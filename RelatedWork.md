# Related Work — KCC_PoC 관련 연구 조사

조사일: 2026-04-20
조사 범위: 4축 — (1) Zero-trust runtime attestation 학술 연구, (2) eBPF 기반 TLS 관측 도구/연구, (3) Multi-cluster service mesh observability, (4) SPIFFE workload attestation & audit

---

## 0. TL;DR

- **4축 교집합 {service mesh × cross-cluster × mTLS 세션 단위 × eBPF 기반 독립 관측}은 선행 연구/오픈소스에서 확인되지 않음** (unoccupied gap).
- **방법론적으로 가장 근접**: AgentSight (arXiv 2508.02736, 2025) — eBPF + TLS boundary tracing, 단 AI agent 대상.
- **산업적으로 가장 근접**: Mira Security "Exported Session Key Passive Decrypt" — `client_random`을 join key로 사용한 유일한 공개 사례. 단 단일 관측자 모델이며 cross-endpoint 재결합 아님.
- **정규 앵커**: RFC 9334 RATS, NIST SP 800-207, NIST SP 800-204A/B.
- **KCC의 차별성**: "(SPIFFE pair) × (512bit handshake randomness) × (bidirectional identity check)"를 **cross-cluster half-session stitching의 join 알고리즘**으로 쓰는 구성은 공개 문헌/구현에 선례가 없음.

---

## 1. 조사 축과 해석

KCC_PoC의 연구 포지션은 다음 세 질문의 교차점에 있다:

1. **Zero-trust의 선언이 런타임에 실증(evidenced)되는가** (→ 축 1, 4)
2. **사이드카 자기보고에 의존하지 않는 독립 관측으로 감사할 수 있는가** (→ 축 2, 3)
3. **두 클러스터가 본 동일 세션을 암호학적으로 재결합할 수 있는가** (→ 축 2, 3)

각 축에서 가장 가까운 선행 연구/시스템을 선별하고, 4축이 겹치는 지점이 비어있음을 보임으로써 기여를 주장한다.

---

## 2. 축 1: Zero-Trust Runtime Attestation (학술)

### 2.1 정규 문서 (Must cite)

| # | 문서 | 역할 | 인용 포인트 |
|---|------|------|-------------|
| A1 | **NIST SP 800-207 Zero Trust Architecture** (Rose et al., 2020) | Canonical ZTA 정의, continuous verification 원칙 | Zero-trust 원칙 정의, 측정·증거 수집 방법은 open |
| A2 | **RFC 9334 RATS Architecture** (Birkholz et al., IETF 2023) | Attester / Verifier / Relying-Party 모델 | KCC의 Agent(Attester) → Correlator(Verifier) → 운영자(Relying Party) 매핑 근거 |
| A3 | **NIST SP 800-204A/B** (Service mesh 보안 가이드) | "정책 시행과 감사 증거의 분리" 권고 | 본 연구가 바로 이 권고의 **메커니즘 구현**임을 주장 가능 |

### 2.2 가장 근접한 학술 연구 (2024–2026)

| # | 논문 | 학회/저널 | 핵심 | KCC 대비 |
|---|------|-----------|------|----------|
| A4 | **AgentSight: System-Level Observability via eBPF** | arXiv 2508.02736 (2025) | eBPF로 **TLS boundary를 syscall 수준에서 추적**하고 kernel 이벤트와 상관 분석 | **방법론이 가장 유사**. 대상이 AI agent라 service-mesh mTLS 감사는 아님 |
| A5 | **Towards Continuous Integrity Attestation and Its Applications** | DSN 2025 (Wang et al.) | 원격 attestation을 런타임 지속 측정으로 확장 | "declared vs enforced" 정신 동일, 단 host integrity 차원 |
| A6 | **TPM-Based Continuous RA for 5G VNFs on Kubernetes** | arXiv 2510.03219 (2025) | Keylime + IMA로 K8s pod 단위 지속 attestation | **가장 가까운 ZT-on-K8s baseline**. TPM/IMA 기반 vs 본 연구 eBPF 세션 기반 |
| A7 | **On Bridging CFI and Attestation (CFA+)** | USENIX Security 2024 (Ammar et al.) | Runtime integrity attestation, ~3% 오버헤드 | "evidencing" 철학 공유, 바이너리 범위 vs mesh 범위 |
| A8 | **Nitro: Tamper-Evident Logging in eBPF** | arXiv 2509.03821 (2025) | eBPF 전용 tamper-evident audit log | 본 연구의 증거 저장소 정당화에 사용 가능 |
| A9 | **Enhancing Microservice Security Through Vulnerability-Driven Trust in the Service Mesh** | Sensors (MDPI) 2025 | 관측된 마이크로서비스 행위로 runtime trust 값 조정 | "continuous trust in mesh"가 가장 근접, 단 커널 증거 아님 |
| A10 | **Control-Flow Attestation: Concepts, Solutions, and Open Challenges** | Computers & Security 2024 (Sisejkovic et al.) | CFA 30+ 논문 서베이 | 용어(attestation vs verification) 정리 근거 |
| A11 | **Bomfather: eBPF-based Kernel-level Supply-Chain Monitoring** | arXiv 2503.02097 (2025) | Merkle-tree로 build-time 커널 이벤트 attestation, ZTA 명시 | "eBPF as ZT evidence source" 프레이밍 공유 |
| A12 | **P4Control: Cross-Host IFC via Programmable Switches + eBPF** | arXiv 2405.14970 (2024) | 라인속도 DIFC로 least-privilege ZTA | Cross-host enforcement, 본 연구의 cross-cluster audit과 대조 쌍 |

### 2.3 축 1 요약

Zero-trust runtime attestation 분야는 최근 1–2년 사이에 급성장 중이며, 특히 **eBPF를 증거 소스로 쓰는 방향(A4, A8, A11)** 과 **K8s 위의 지속 attestation(A6)** 이 본 연구와 가장 인접하다. 그러나 **모두 host/binary/build 단위 혹은 AI agent 단위**이고, **service mesh의 cross-cluster mTLS 세션을 1급 감사 단위로 삼은 연구는 부재**하다.

---

## 3. 축 2: eBPF 기반 TLS 관측

### 3.1 오픈소스 도구 맵핑

| # | 도구 | 관측 목표 | Hook 지점 | Handshake 난수 추출 | SPIFFE 결합 | Cross-cluster |
|---|------|-----------|-----------|---------------------|-------------|---------------|
| B1 | **Pixie (New Relic)** | L7 평문 payload, 지연 | `SSL_write/read`, `kTLS` | ✗ (handshake latency만) | ✗ | ✗ |
| B2 | **ecapture (gojue)** | SSL 평문 + master secret keylog | `SSL_write/read/SSL_KEY_LOG` | △ (keylog용 덤프, 매칭 키 용도 ✗) | ✗ | ✗ |
| B3 | **Cilium Hubble** | L3-L7 flow + identity label | socket/XDP | ✗ | △ (Cilium mTLS Beta에서만) | △ (flow 관측, 세션 재결합 ✗) |
| B4 | **Tetragon** | 프로세스/syscall/보안 이벤트 | TracingPolicy (uprobe 선언 가능) | ✗ (기본 템플릿 없음) | ✗ | ✗ |
| B5 | **Inspektor Gadget `trace_ssl`** | OpenSSL/GnuTLS/NSS 평문 | uprobe | ✗ | ✗ | ✗ |
| B6 | **Falco** | syscall/K8s audit 규칙 | kprobe/syscall | ✗ (TLS 내부 미관측) | ✗ | ✗ |
| B7 | **sslsniff / BCC tools / snoopy** | OpenSSL 평문 | uprobe | ✗ | ✗ | ✗ |

### 3.2 학술/산업 유사 방향

| # | 참고 | 핵심 | KCC 대비 |
|---|------|------|----------|
| B8 | **Pixie "eBPF TLS tracing" 블로그/LPC 논문** (Dom Del Nano, 2023–2024) | OpenSSL `SSL` 구조체 offset 추출로 fd 연결 | **KCC의 `ssl_offsets_map` 아이디어의 기술적 원류**. 그러나 **client_random/server_random을 매칭 키로 쓴다는 발상은 이 계열에 없음** |
| B9 | **Mira Security — Exported Session Key Passive Decrypt** (산업 백서 3부작) | **`client_random`을 조인 키로 사용**: "endpoint가 export한 session key ↔ 중앙 decryption appliance가 받은 flow" | 공개 문헌에서 `client_random`을 join key로 명시한 거의 **유일한 사례**. 단 단일 관측자 모델이며 **두 endpoint의 독립 관측을 재결합하는 모델 아님** |
| B10 | **TLS fingerprinting (JA3/JA4)** (Brotherston 2015, Husák et al. 2016, Springer) | ClientHello 구성으로 **클라이언트 종류** 식별 | "동종 클라이언트 분류"이지 세션 단위 매칭 아님 — 전제부터 다름 |
| B11 | **eunomia sslsniff tutorial** | OpenSSL uprobe 교육 자료 | 구현 레퍼런스 |

### 3.3 축 2 요약

**TLS observability 생태계의 관측 목표는 거의 전적으로 "평문 payload"** 이다. `SSL_do_handshake`는 대부분 handshake 지연 측정용으로만 언급되며, 구조체에서 `client_random` / `server_random`을 뽑는 공개 코드는 ecapture의 keylog 덤프(Wireshark 복호화용) 정도다. **"두 endpoint의 독립 관측이 생성한 handshake 난수를 cross-observer 매칭 키로 사용한다"는 구상은 공개 오픈소스/논문에서 확인되지 않는다**. Mira Security가 유사한 용도로 `client_random`을 쓰지만 모델이 다르다.

---

## 4. 축 3: Multi-Cluster Service Mesh Observability

### 4.1 주요 솔루션 비교

| # | 솔루션 | 관측/기록 | Cross-cluster 매칭 방식 | 독립 관측? | 한계 |
|---|--------|-----------|-------------------------|------------|------|
| C1 | **Istio Multi-Primary + Prometheus federation** | Envoy metric/access log, SPIFFE SVID | 서비스 이름 + trace-id (B3/W3C) 전파 | ✗ (사이드카 자기보고) | Envoy 오염 시 로그도 오염 |
| C2 | **Kiali multi-cluster** | 메트릭/트래픽 그래프 | cluster ID label + 서비스 메타 | ✗ | 토폴로지 가시화 중심, 감사 체인 부재 |
| C3 | **Linkerd multi-cluster** | linkerd-proxy tap/metric | Service mirror 이름 매칭 | ✗ | Gateway 종단으로 원 peer 5-tuple 소실 |
| C4 | **Consul mesh federation** | Envoy telemetry + intentions log | Mesh Gateway SNI | ✗ | Intentions 수준 기록, 세션-레벨 암호학적 증거 없음 |
| C5 | **SkyWalking Service Mesh** | Envoy ALS 기반 | trace-id + segment span | ✗ | Envoy 비협조 시 데이터 공백 |
| C6 | **OpenTelemetry + Tempo/Jaeger** | OTLP span, baggage | W3C traceparent | ✗ | Trace context 변조·누락 시 stitching 실패 |

### 4.2 관련 학술 연구

| # | 논문/문서 | 핵심 |
|---|-----------|------|
| C7 | **"A study on the security implications of service meshes"** (Ghavamnia et al., 2022–2024) | mTLS identity 검증 다루지만 **cross-cluster 감사 무결성은 open problem으로 명시** |
| C8 | **"Understanding and Detecting Performance/Security Issues in Service Mesh"** (Li et al.) | 사이드카 자체가 신뢰경계의 일부라는 가정의 위험 지적 |
| C9 | **CNCF TAG-Security Cloud Native Security Whitepaper v2 / Zero Trust whitepaper** | 관측 데이터 위·변조 가능성을 **공식적으로 언급**, 해결책은 구현자 몫 |
| C10 | **Federated mesh (CNCF Admiral, Submariner, OCM)** | 제어평면 연합 중심, 데이터평면 감사 합성은 out-of-scope |
| C11 | **Performance Comparison of Service Mesh Frameworks: MTLS Test Case** (arXiv 2411.02267, 2024) | mTLS 오버헤드 벤치마크 — 본 연구 오버헤드 비교 기준 |

### 4.3 축 3 요약

기존 multi-cluster mesh observability는 3가지 조인 방식 중 하나에 의존한다: **(i) name-based, (ii) trace-ID 전파, (iii) 5-tuple/SNI**. 공통적으로 **사이드카 자기보고**가 전제이며, 양 클러스터의 독립 관측을 암호학적으로 묶는 메커니즘은 없다. Istio 공식 문서는 access log/metric이 "데이터플레인 자기보고"임을 **명시적으로 인정**하며, NIST SP 800-204A/B도 "정책 시행과 감사 증거의 분리"를 권고하지만 구체적 메커니즘은 열어둔다. **이 공백이 KCC가 기여할 공간이다.**

---

## 5. 축 4: SPIFFE Workload Attestation & Audit

### 5.1 핵심 개념 구분

```
Issuance audit     ← SPIRE audit_log_enabled
  "누구에게 SVID를 발급했는가" (control-plane 기록)
        vs.
Usage attestation  ← 본 연구의 기여 지점
  "발급된 SVID가 실제 어떤 peer와 mTLS 세션을 맺었는가" (data-plane 증거)
```

### 5.2 관련 시스템/연구

| # | 자료 | 범주 | 세션 단위 Usage 증명? | Cross-TD? |
|---|------|------|----------------------|-----------|
| D1 | **SPIFFE Specification** | 표준 | ✗ (명세 범위 외) | Federation 명세 제공 |
| D2 | **SPIRE Server Audit Log** (`audit_log_enabled`) | 공식 구현 | ✗ (발급 이벤트만) | 제한적 |
| D3 | **SPIRE Agent Workload Attestation** (k8s, unix, docker selectors) | 공식 구현 | △ (SVID fetch 시점까지만) | ✗ |
| D4 | **CNCF Zero Trust Whitepaper v2** | 백서 | 개념 언급만 | 개념 수준 |
| D5 | **SPIRL / identity for microservices** 계열 (Feng et al.) | 학술 | ✗ | ✗ |
| D6 | **Teleport Machine ID / Workload Identity** | 상용 | △ (proxy 경유 시 세션 녹화) | Federation 지원 |
| D7 | **HashiCorp Consul Connect** (SPIFFE 사용) | 상용 | ✗ (Envoy access log 의존) | Multi-cluster |
| D8 | **HashiCorp Boundary** | 상용 | △ (Boundary 프록시 경유 세션만) | 제한적 |
| D9 | **Istio + SPIFFE (Citadel → Istiod)** | 오픈소스 | ✗ (Envoy self-report) | Multi-cluster |
| D10 | **Attested TLS / RA-TLS** (Knauth et al. 2018+) | 학술 | ✓ (세션 단위), 단 **TEE attestation 바인딩** | ✗ |
| D11 | **Keylime** | 오픈소스 RA | ✗ (노드 단위) | ✗ |
| D12 | **SLSA + in-toto attestations** | 공급망 | ✗ (빌드 단계) | ✗ |
| D13 | **Establishing Workload Identity for Zero-Trust CI/CD via SPIFFE** (arXiv 2504.14760, 2025) | 학술 | ✗ (CI/CD) | ✗ |
| D14 | **eBPF TLS 관측 도구 (Pixie, Tetragon, Inspektor Gadget)** | 도구 | △ (관측은 가능, SPIFFE 해석 별도) | ✗ |

### 5.3 축 4 요약

**SPIRE 공식 audit은 issuance 이벤트까지**이며, 발급된 SVID가 어느 peer와 세션을 맺었는지는 기록하지 않는다. 서비스 메시는 Envoy self-report에 의존하고, Teleport/Boundary는 전용 프록시 경유를 전제로 한다. **RA-TLS**가 "세션 단위 attestation"을 제공하지만 이는 하드웨어 증명이며 **SPIFFE pair의 독립 관측**은 아니다. 결과적으로 **"SPIFFE identity가 실제 mTLS 세션에 사용되었음"을 data-plane 외부의 독립 관측자로 포착하고, cross-trust-domain federation 맥락에서 identity pair의 정합성을 검증하는 연구**는 명확한 공백이다.

---

## 6. 4축 교차 분석: 연구 공백

```
        ┌────────────────────────────────────────────┐
        │     Service-mesh mTLS 세션 단위 감사       │
        │                                            │
        │  ┌───────────── 축 1 ─────────────┐        │
        │  │  Zero-Trust runtime attestation │       │
        │  │      AgentSight, Keylime-K8s,   │       │
        │  │      Nitro, CFA+                │       │
        │  └─────────────────┬───────────────┘       │
        │                    │                       │
        │  ┌──── 축 2 ───────┴──── 축 3 ────┐        │
        │  │  eBPF TLS tracing     Multi-cluster    │
        │  │  Pixie, Tetragon,    mesh observability│
        │  │  ecapture, Mira      Istio MP, Kiali,  │
        │  │                      Linkerd mc        │
        │  └─────────────────┬───────────────┘       │
        │                    │                       │
        │  ┌───────── 축 4 ──┴──────────┐            │
        │  │ SPIFFE attestation & audit │            │
        │  │  SPIRE audit_log, RA-TLS   │            │
        │  └────────────────┬───────────┘            │
        │                   │                        │
        │    ★  교집합(비어있음): KCC_PoC  ★          │
        │   cross-cluster × session-grained ×        │
        │   eBPF-independent × SPIFFE-anchored       │
        └────────────────────────────────────────────┘
```

**비어있는 이유 (정리)**:

| 축 | 연구는 어디까지 왔는가 | 왜 교집합에 도달하지 못하는가 |
|----|------------------------|------------------------------|
| 1 | Host/binary/build 단위 attestation | Session 단위로 내려오지 않음 |
| 2 | eBPF로 TLS 관측 가능 | 대부분 평문 payload 목적; handshake 난수를 cross-observer join key로 쓰는 발상 부재 |
| 3 | Mesh가 cross-cluster 메트릭·트레이스 제공 | 사이드카 자기보고에 의존; 암호학적 매칭 키 없음 |
| 4 | SPIFFE가 identity 발급을 표준화 | 발급 감사까지; 실사용 attestation 미비 |

**가장 근접한 3개 연구/시스템 (triangulation)**:
1. **AgentSight** (A4) — eBPF + TLS boundary tracing 방법론
2. **TPM/Keylime K8s continuous RA** (A6) — ZT on K8s의 지속 attestation 아키텍처
3. **Mira Security Passive Decrypt** (B9) — `client_random`을 join key로 사용한 유일한 산업 사례

이 세 연구의 교집합에 있지도, 합집합에 포함되지도 않는 공간 — **"사이드카 외부 eBPF 관측으로 두 클러스터의 mTLS 세션을 handshake 난수와 SPIFFE pair로 재결합하여 zero-trust 선언을 실증하는 감사"** — 가 KCC의 기여 지점이다.

---

## 7. KCC_PoC의 차별성 주장 (4+α)

본 연구가 방어 가능한 차별성:

1. **관측자 독립성**: 사이드카가 아닌 kernel eBPF에서 관측 → self-report 가정 제거. (축 2, 3 대비)
2. **암호학적 매칭 키**: `client_random` + `server_random`(512bit, CSPRNG, 키 유도 편입)을 cross-observer join key로 승격. 공개 문헌 선례 없음. (축 2 대비)
3. **Cross-cluster session stitching**: 두 클러스터 독립 관측을 단일 감사 레코드로 재결합. 기존 multi-cluster observability의 name/trace-id stitching과 본질적으로 다름. (축 3 대비)
4. **SPIFFE Usage Attestation**: 발급 감사(SPIRE audit)와 구별되는 "실사용 증거". Data-plane 외부에서 생성. (축 4 대비)
5. **"부재의 시그널화"**: Orphan half-session을 보안 이벤트로 1급 시민화. 기존 access log 감사는 "있는 이벤트"만 본다는 점에서 구조적 차별. (축 1, 3 대비)

---

## 8. 예상 리뷰어 질문 대응 매트릭스

| 예상 질문 | 근거 문헌 | 답변 요지 |
|-----------|-----------|-----------|
| "AgentSight와 무엇이 다른가?" | A4 | 대상 도메인이 AI agent ↔ service mesh. SPIFFE pair를 identity anchor로 쓰는 것과 cross-cluster half-session stitching은 AgentSight 범위 밖 |
| "Keylime/TPM continuous RA로 충분하지 않나?" | A6 | Hardware attestation은 노드 무결성을 증명할 뿐, **세션이 실제로 수립되었고 누가 누구와 맺었는지**는 증명하지 못함 |
| "Cilium Hubble이 이미 cross-cluster observability를 제공한다" | B3 | Hubble은 flow 관측 + identity label이지만 **handshake 난수 추출·cross-observer 재결합은 없음**. 또한 Cilium 없는 환경(Istio, Consul, Linkerd)에 적용 불가 |
| "Pixie가 이미 TLS tracing을 한다" | B1, B8 | Pixie는 평문 payload가 목표, handshake 매칭 키 개념 부재. KCC의 `ssl_offsets_map`는 Pixie의 offset 추출 기법에서 영감을 받았으나 목적이 전혀 다름 |
| "Mira Security가 이미 `client_random`을 join key로 쓴다" | B9 | Mira는 단일 관측자(중앙 appliance)가 endpoint에서 export한 key를 받아 복호화하는 모델. **두 endpoint 관측자가 각자 생성한 증거를 재결합**하는 모델이 아님 |
| "SPIRE audit log로 충분하지 않나?" | D2 | SPIRE는 issuance만, 실제 session 성립·상호 식별은 기록하지 않음 |
| "RA-TLS로 대체 가능한가?" | D10 | RA-TLS는 TEE 기반 workload 증명을 TLS에 바인딩. KCC는 non-TEE, identity pair의 cross-observer 매칭 — 보완적 관계 |
| "JA3/JA4 fingerprinting이 비슷하지 않나?" | B10 | JA3/JA4는 **ClientHello 구조**로 클라이언트 종류 분류. 본 연구는 **handshake 난수**로 개별 세션 매칭 — 완전히 다른 primitive |
| "Enforcement를 안 하는데 무슨 의미인가?" | A1, A3 | NIST SP 800-207의 continuous verification과 800-204A/B의 "정책 시행과 감사 증거 분리" 권고를 구현. Enforcement는 기존 mTLS/SPIFFE 스택 몫 |

---

## 9. Citation 전략 (우선순위)

**반드시 인용 (normative/foundational)**
- NIST SP 800-207 (A1)
- RFC 9334 RATS (A2)
- NIST SP 800-204A/B (A3)
- SPIFFE Specification (D1)

**반드시 비교 (closest prior art)**
- AgentSight (A4) — 방법론
- TPM/Keylime K8s continuous RA (A6) — 아키텍처
- Mira Security Passive Decrypt (B9) — join key 아이디어
- Vulnerability-Driven Trust in Mesh (A9) — continuous trust in mesh
- CFA+ (A7) — runtime evidence 철학

**방법론 계보 / 레퍼런스**
- Pixie eBPF TLS tracing (B8) — `ssl_offsets_map` 원류
- Nitro (A8) — tamper-evident eBPF 로깅
- Bomfather (A11) — eBPF as ZT evidence source
- RA-TLS (D10) — 대체/보완 관계

**서비스 메시 컨텍스트**
- Istio/Linkerd/Consul 공식 docs (C1–C4)
- CNCF TAG-Security Cloud Native Security Whitepaper (C9)
- Ghavamnia et al. security survey (C7)
- Performance Comparison of Service Mesh mTLS (C11)

**성능 베이스라인**
- CFA+ 오버헤드 (A7) — ~3% 기준
- Mesh mTLS 오버헤드 논문 (C11) — 메시 자체 오버헤드

---

## 10. 결론

**4축 교집합은 비어있다**. KCC_PoC는

- 축 1의 "runtime evidence" 철학을
- 축 2의 "eBPF TLS boundary tracing" 기법으로 구현하되
- 축 3의 "cross-cluster session stitching" 문제에 적용하고
- 축 4의 "SPIFFE identity anchoring"으로 감사 증거를 정당화

하는, 기존 공개 문헌과 오픈소스에 직접적 선례가 없는 조합이다. 따라서 논문의 novelty 주장은 "기존에 없던 완전 신규 발명"이 아니라 **"네 분야의 원숙한 도구와 개념을 한 번도 조합된 적 없는 방식으로 합성하여, 규제 문서(NIST 800-207/204)가 권고했으나 구체 메커니즘이 비어있던 공간을 채운다"** 로 프레이밍하는 것이 방어적으로 가장 안전하다.

---

## 부록: 주요 참고 URL

### 학술 논문
- [AgentSight (arXiv 2508.02736, 2025)](https://arxiv.org/html/2508.02736v1)
- [TPM-Based Continuous RA for 5G VNFs on K8s (arXiv 2510.03219)](https://arxiv.org/html/2510.03219v1)
- [CFA+ (USENIX Security 2024)](https://www.usenix.org/system/files/usenixsecurity24-ammar.pdf)
- [Towards Continuous Integrity Attestation (DSN 2025)](https://gangw.cs.illinois.edu/dsn25.pdf)
- [Control-Flow Attestation Survey (arXiv 2408.06304)](https://arxiv.org/abs/2408.06304)
- [Nitro Tamper-Evident eBPF Logging (arXiv 2509.03821)](https://arxiv.org/html/2509.03821v1)
- [Bomfather (arXiv 2503.02097)](https://arxiv.org/html/2503.02097v1)
- [P4Control (arXiv 2405.14970)](https://arxiv.org/html/2405.14970v1)
- [SPIFFE Zero-Trust CI/CD (arXiv 2504.14760)](https://arxiv.org/html/2504.14760v1)
- [Service Mesh mTLS Performance (arXiv 2411.02267)](https://arxiv.org/abs/2411.02267)
- [Vulnerability-Driven Trust in Service Mesh (Sensors 2025)](https://www.mdpi.com/1424-8220/25/3/914)
- [SLR on Zero Trust Architecture (Sensors 2025)](https://www.mdpi.com/1424-8220/25/19/6118)
- [Cryptographic Analysis of TLS 1.3 (IACR 2020/1044)](https://eprint.iacr.org/2020/1044.pdf)
- [Husák et al. TLS Fingerprinting (Springer 2016)](https://link.springer.com/article/10.1186/s13635-016-0030-7)

### 표준 / 정규 문서
- [NIST SP 800-207 Zero Trust Architecture](https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf)
- [RFC 9334 RATS Architecture](https://datatracker.ietf.org/doc/rfc9334/)

### 오픈소스 / 산업 자료
- [Pixie eBPF TLS tracing blog](https://blog.px.dev/ebpf-openssl-tracing/)
- [Pixie — Past/Present/Future of eBPF TLS tracing](https://blog.px.dev/ebpf-tls-tracing-past-present-future/)
- [Pixie Linux Plumbers Conference paper](https://lpc.events/event/11/contributions/945/attachments/896/1750/Paper%20(PDF).pdf)
- [ecapture (GitHub: gojue/ecapture)](https://github.com/gojue/ecapture)
- [Inspektor Gadget trace_ssl](https://inspektor-gadget.io/docs/latest/gadgets/trace_ssl/)
- [Tetragon (GitHub: cilium/tetragon)](https://github.com/cilium/tetragon)
- [Cilium Mutual Authentication (SPIFFE)](https://docs.cilium.io/en/latest/network/servicemesh/mutual-authentication/mutual-authentication/)
- [Mira Security Exported Session Key Passive Decrypt](https://mirasecurity.com/exported-session-key-passive-decrypt-pt3/)
- [eunomia sslsniff tutorial](https://eunomia.dev/tutorials/30-sslsniff/)
- [eBPF Applications Landscape](https://ebpf.io/applications/)

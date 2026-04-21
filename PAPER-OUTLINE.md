# PAPER-OUTLINE.md — 논문 작성 로드맵

작성일: 2026-04-20
상태: 초안 (검토 및 피드백 대기)

> 본 문서는 지금까지의 논의를 바탕으로 논문 작성에 필요한 핵심 요소(제목, 초록, 구조, 기여, 포지셔닝, 용어)를 한 자리에 모아둔 작업용 로드맵입니다.
> 상세 설계는 [`Design.md`](./Design.md), 구현 검토는 [`ANALYSIS.md`](./ANALYSIS.md), 선행 연구 분석은 [`RelatedWork.md`](./RelatedWork.md)를 참조.

---

## 1. 메타 정보

### 1.1 제목 (국문지 스타일, 확정안 — 4-키워드 압축 버전)

**국문 제목**
> **"Zero-Trust 서비스 메시의 eBPF 기반 Cross-Cluster mTLS 세션 감사 기법"**

**영문 제목** (국문지 병기 필드용)
> **"An eBPF-Based Auditing Technique for Cross-Cluster mTLS Sessions in Zero-Trust Service Meshes"**

**포함된 4대 핵심 개념**: Zero-Trust · 서비스 메시 · eBPF · mTLS 세션 감사
*(Cross-Cluster는 mTLS 세션의 수식어로 녹여 키워드 수 초과 방지)*

**대안 (투고 학회 성격에 따라 선택 가능)**
- 시스템/네트워크 학회 스타일: *"eBPF 기반 멀티 클러스터 mTLS 세션의 Zero-Trust 감사 기법"*
- 보안·실증 강조 버전: *"멀티 클러스터 서비스 메시의 Zero-Trust 런타임 실증을 위한 mTLS 세션 감사 기법"*
- 최대 압축 버전 (21자): *"멀티 클러스터 서비스 메시의 Zero-Trust 런타임 실증 감사 기법"*

### 1.2 키워드 (5–7개 권장)

- Zero-Trust (제로 트러스트)
- Service Mesh (서비스 메시)
- mTLS Session Auditing (mTLS 세션 감사)
- eBPF
- SPIFFE Identity
- Runtime Attestation (런타임 실증)
- Cross-Cluster Observability (클러스터 간 관측성)

### 1.3 핵심 문장 (Abstract 첫 문장 / 엘리베이터 피치)

**국문**
> "본 논문에서는 멀티 클러스터 서비스 메시 환경에서 Zero-Trust 선언이 런타임에 실제로 지켜지는지를 사이드카 외부의 독립적 관측으로 실증하기 위하여, eBPF 기반 mTLS 세션 캡처와 SPIFFE Identity·TLS 핸드셰이크 Randomness의 2단계 상관분석을 결합한 Cross-Cluster 감사 기법을 제안한다."

**영문**
> "We present an audit framework that runtime-attests zero-trust declarations in service meshes by replacing sidecar self-reporting with kernel-level eBPF observation and correlating cross-cluster mTLS sessions through cryptographic invariants of the TLS handshake."

---

## 2. Abstract 초안

### 2.1 국문 Abstract

```
Zero-Trust 서비스 메시는 클러스터 경계를 넘어서도 mTLS와 SPIFFE Identity로
강제된 상호 인증을 "선언"한다. 그러나 현재의 관측 스택은 각 클러스터 내부
사이드카의 자기보고(self-reporting)에 의존하여, 이러한 선언이 실제로
준수되었는지를 독립적으로 검증할 수 없다. 본 논문에서는 멀티 클러스터
서비스 메시 환경에서 Cross-Cluster mTLS 세션의 증거 기반(evidence-based)
감사를 위한 기법을 제안한다.

제안 기법은 두 가지 암호학적 불변량의 결합을 핵심으로 한다.
(1) SPIFFE Identity는 클러스터 경계를 넘어 불변이며,
(2) TLS 핸드셰이크의 client_random과 server_random(총 512비트 CSPRNG)은
키 유도에 편입되어 위조 불가능한 세션 단위 매칭 키로 작동한다.
이 두 불변량을 각 노드에 배치된 eBPF 에이전트가 SSL_do_handshake에
부착된 uprobe/uretprobe로 캡처하고, 중앙 상관분석기가 (i) SPIFFE Identity
Pair 기반 그룹핑, (ii) 핸드셰이크 Randomness 기반 세션 확정, (iii) 양방향
Identity 무결성 검증의 3단계 상관분석으로 half-session을 완전한 감사
레코드로 재조립한다. 매칭에 실패한 half-session은 관측 비대칭(observation
asymmetry) 시그널로 기록되어 한쪽 에이전트의 침해나 라우팅 이상을 탐지하는
경로가 된다.

OpenSSL 3.0.13 기반 Python mTLS 환경과 Istio 1.29의 BoringSSL 기반 Envoy
사이드카 환경에서 PoC를 검증하였으며, Cross-Cluster 트래픽에 대해 핸드셰이크
캡처율, 매칭 정확도, 에이전트 오버헤드를 측정하였다. 본 결과는 Zero-Trust
선언을 런타임에 실증(attest)할 수 있는 실용적 경로를 제시한다.
```

### 2.2 영문 Abstract (투고 병기용)

*(국문 Abstract를 토대로 번역; 최종 투고 단계에서 다듬음)*

```
Zero-trust service meshes declare mutually authenticated, cross-cluster
communication via mTLS and SPIFFE identities. However, existing observability
stacks rely on sidecar self-reporting and cannot independently verify whether
these declarations hold at runtime. We propose an evidence-based auditing
technique for cross-cluster mTLS sessions in multi-cluster service meshes.

Our approach combines two cryptographic invariants: (1) SPIFFE identity is
invariant across cluster boundaries, and (2) the TLS handshake's client_random
and server_random (512 bits of CSPRNG entropy total) are incorporated into key
derivation, making them unforgeable session-level matching keys. A per-node
eBPF agent captures these invariants via uprobe/uretprobe on SSL_do_handshake,
and a central correlator reassembles half-sessions into complete audit records
through three-stage correlation: SPIFFE identity-pair grouping, handshake
randomness matching, and bidirectional identity validation. Unmatched
half-sessions are recorded as observation-asymmetry signals, providing a
detection path for compromised agents or routing anomalies.

We validate the PoC on OpenSSL 3.0.13 with Python mTLS and on BoringSSL-based
Envoy sidecars in Istio 1.29, measuring handshake capture rate, matching
accuracy, and agent overhead. The results present a practical path toward
runtime-attestable zero-trust in multi-cluster service meshes.
```

---

## 3. NABC 요약

### 3.1 Need (문제)

- Zero-Trust 아키텍처의 제도화: NIST SP 800-207, EO 14028, CISA ZTMM 등 규제가 "선언된 제어"가 아닌 **"실행 증거(runtime evidence)"** 를 요구하는 방향으로 이동.
- Service mesh가 Zero-Trust의 사실상의 구현체로 자리 잡았으나, mesh 관측 스택은 **사이드카 자기보고**에 의존 — enforcement와 audit이 같은 주체에서 발생하는 구조적 결함.
- Cross-cluster 환경에서 각 클러스터는 자기 쪽의 **half-session**만 본다. 양쪽을 묶는 공식 메커니즘은 name-based/trace-ID stitching 수준에 머묾.
- 해결되지 못한 세 가지 질문:
  1. "A클러스터의 X가 B클러스터의 Y에게 **정말로** 연결했는가?" (사이드카 로그 없이)
  2. "관측이 사라진 세션은 무엇이었는가?" (부재의 의미)
  3. "사이드카가 침해되었다면 그 사이드카가 보고한 로그를 어떻게 믿는가?"

### 3.2 Approach (접근)

- **관측 포인트 재선택**: 사이드카 user space가 아니라 **kernel eBPF uprobe on `SSL_do_handshake`** — 사이드카 외부 독립 관측.
- **Join key 재선택**: 서비스 이름·5-tuple·trace-id가 아니라 **512bit TLS 핸드셰이크 randomness** — 키 유도에 편입되므로 위조 불가능.
- **3단계 상관분석**:
  1. SPIFFE identity pair 그룹핑 (탐색 공간 축소 + 1차 불변량 확인)
  2. `client_random + server_random` 매칭 (확정 매칭)
  3. 양방향 identity 교차 검증 (confidence scoring)
- **부재의 시그널화**: 매칭 실패 half-session = **observation asymmetry** = 보안 이벤트.

### 3.3 Benefit (이득)

- 사이드카 침해 시나리오에서도 독립 감사 경로 확보.
- NIST SP 800-204A/B의 "정책 시행과 감사 증거의 분리" 권고를 **구체 메커니즘으로 구현**.
- 포렌식 재구성: 사후에 암호학적 증거로 cross-cluster 세션 재조립.
- Service-mesh-agnostic: OpenSSL/BoringSSL 기반 mesh(Istio, Consul, Linkerd OpenSSL path)에 모두 적용.
- Handshake 시점에만 발화 → steady-state 오버헤드 미미.

### 3.4 Competition (선행 연구)

상세 [`RelatedWork.md`](./RelatedWork.md) 참조. 요약:

- 4축 교집합 **{service mesh × cross-cluster × mTLS 세션 단위 × eBPF 독립 관측}** 은 공개 문헌·오픈소스에서 **unoccupied**.
- 근접한 3건 (triangulation):
  - AgentSight (arXiv 2508.02736, 2025) — eBPF+TLS boundary tracing 방법론 (AI agent 대상)
  - TPM/Keylime K8s continuous RA (arXiv 2510.03219, 2025) — ZT on K8s (hardware attestation 기반)
  - Mira Security Passive Decrypt — `client_random`을 join key로 쓴 유일 산업 사례 (단일 관측자)

---

## 4. 논문 구조 (섹션 outline)

| § | 제목 | 핵심 내용 | 참고 문서 |
|---|------|-----------|-----------|
| 1 | 서론 | Zero-Trust 선언 vs 실증 갭, 3가지 미해결 질문, 기여 요약 | — |
| 2 | 배경 및 위협 모델 | Service mesh, mTLS, SPIFFE, 사이드카 신뢰 가정 | — |
| 3 | From Declared to Evidenced Zero-Trust | 동기 섹션, "declared vs evidenced" 서사 | — |
| 4 | 두 개의 불변량 (Two Invariants) | SPIFFE identity의 cross-cluster 불변성 + handshake randomness의 위조 불가능성 | — |
| 5 | 설계 | Half-Session 모델, 3단계 상관분석, Orphan 감지 | [Design.md §1-§9](./Design.md) |
| 6 | 구현 | eBPF uprobe, SSL 구조체 offset 추출(OpenSSL/BoringSSL), SDS 환경 CertResolver 5-mode, Correlator HTTP API, SQLite 저장소 | [Design.md §4-§5](./Design.md) |
| 7 | 평가 | 핸드셰이크 캡처율, 매칭 정확도, Agent 오버헤드(wrk2), Orphan FP rate, 침해 시나리오 탐지 시간 | TBD |
| 8 | 사례 연구 | (a) OpenSSL 로컬 mTLS, (b) Istio 1.29 multi-primary, (c) 주입된 사이드카 침해 시나리오 | — |
| 9 | 논의 (Toward Attestable Zero-Trust) | Connection pooling, TLS session resumption, Rustls, L7 확장(eStitch 조인), K8s 배포 | [Design.md §10](./Design.md) |
| 10 | 관련 연구 | 4축 비교 + 공백 분석 | [RelatedWork.md](./RelatedWork.md) |
| 11 | 결론 | "declared → evidenced → attestable" 서사 수렴, 후속 연구 방향 | — |

---

## 5. Contributions (Introduction §1 말미 표준 항목)

본 논문의 기여는 다음 네 가지다:

1. **사이드카 독립 감사 모델**: Cross-cluster mTLS 세션에 대한 사이드카 외부 eBPF 관측 기반 감사 모델을 제안하고, 사이드카 침해 가정 하에서도 유효한 감사 증거 경로를 제시한다.

2. **암호학적 Cross-Observer Join Key**: TLS 핸드셰이크 randomness(`client_random + server_random`, 512bit CSPRNG)의 위조 불가능성을 **cross-observer 매칭 키**로 승격시키고, SPIFFE identity pair와 결합한 3단계 상관분석을 설계한다.

3. **부재의 시그널화**: 매칭 실패 half-session을 **observation asymmetry** 보안 이벤트로 1급 시민화하여, absence-of-evidence를 evidence-of-compromise로 전환하는 감사 루프를 구성한다.

4. **OpenSSL/BoringSSL offset-agnostic 구현 공개**: OpenSSL 3.x 및 BoringSSL(Envoy)에 대해 런타임 offset 주입 방식의 eBPF 구현을 제공하며, Istio 1.29 multi-primary 실환경에서 검증한다.

---

## 6. 위협 모델 (§2의 부속)

### 6.1 가정 (Trust Assumptions)

- **신뢰**:
  - Linux 커널 무결성 (eBPF 실행 환경)
  - SPIRE/SPIFFE CA의 SVID 발급 무결성
  - 최소 한 노드의 KCC Agent는 정직
- **불신 (Threat)**:
  - 사이드카(Envoy, linkerd-proxy)는 침해 가능
  - Mesh 제어 평면(istiod)은 오설정·정책 누락 가능
  - Cross-cluster 네트워크 경로는 관측·조작 가능 (TLS 자체 보안성은 유지)

### 6.2 위협 모델에서 다루는 것 / 다루지 않는 것

| 다룸 | 다루지 않음 |
|------|-------------|
| 사이드카 access log 위·변조 | Linux 커널 침해 (eBPF/BPF map 조작) |
| 사이드카 자체의 false positive 보고 | SPIRE 자체 침해 (SVID 대량 오발급) |
| Cross-cluster 경로에서 한쪽 관측 drop | TLS 자체 파손 (handshake 위조) |
| Mesh 제어 평면 오설정으로 인한 plaintext fallback | 앱 계층 침해 (악성 앱) — 직접 대상 아님 |

---

## 7. 포지셔닝 문장 (오해 방지용)

§1 또는 §2에 다음 경계선 문장을 반드시 포함:

> "본 연구는 Zero-Trust 정책을 enforce하는 시스템이 아니라, 이미 선언된 Zero-Trust 정책이 런타임에 실제로 관철되었는지를 암호학적 증거로 사후 감사(post-hoc audit)하는 기법이다. Enforcement는 기존의 mTLS/SPIFFE 스택이 담당하며, 본 연구는 그 enforcement의 성공 여부에 대한 **독립 관측 계층(independent observation layer)** 을 제공한다."

---

## 8. 용어 체계 (논문 전체에서 일관 사용)

| 핵심 용어 | 정의 | 반복 영역 |
|-----------|------|-----------|
| **Declared Zero-Trust** | 정책·설정 수준에서 선언된 Zero-Trust 제어 | §1, §3, §10 |
| **Evidenced Zero-Trust** | 런타임 증거로 실제 관철 여부가 증명된 상태 | §1, §4, §11 |
| **Attestable Zero-Trust** | 제3자가 독립 검증할 수 있는 Zero-Trust | §9, §11 |
| **Half-Session** | 한쪽 클러스터의 eBPF 에이전트가 관측한 mTLS 핸드셰이크 증거 | §5, §6 |
| **Half-Session Stitching** | 두 half-session을 하나의 감사 레코드로 재결합 | §5 |
| **Observation Asymmetry** | 한쪽에서만 관측된 세션 = 보안 이벤트 | §5, §8 |
| **Cross-Observer Join Key** | 두 독립 관측자가 같은 세션에 대해 동일한 값을 관측하게 하는 매칭 키 | §4 |
| **Runtime Attestation** | 실행 중 시스템이 특정 속성을 만족함을 검증 가능한 증거로 생성 | §3, §11 |

**규칙**:
- 한 문단에 동일 개념을 2개 이상 표현으로 바꿔 쓰지 않는다 (예: "검증/감시/모니터링"을 섞어 쓰지 않는다).
- 제목·초록·§1 첫 단락·Contributions·Conclusion 5곳에 핵심 3대 어휘(Declared / Evidenced / Attestable)를 반드시 포함한다.

---

## 9. 평가 계획 (§7 스케치)

TBD — 실제 측정 후 확정.

| # | 지표 | 측정 방법 | 타깃/가설 |
|---|------|-----------|-----------|
| E1 | Handshake 캡처율(Recall) | synthetic load에서 실제 세션 수 대비 캡처 수 | ≥ 99% |
| E2 | 매칭 정확도(Precision) | 섞인 세션 쌍을 정확히 매칭하는 비율 | = 100% |
| E3 | Agent 오버헤드 | wrk2로 p50/p95/p99 latency, CPU, memory | p99 ≤ 5%? |
| E4 | Orphan False Positive | 건강한 환경에서 orphan 발생률 | near-zero |
| E5 | 침해 탐지 시간 | 주입된 한쪽 억제 시나리오 → orphan 검출 지연 | ≤ TTL |
| E6 | 확장성 | 세션/초 증가에 따른 correlator 지연 | 선형 (hash O(1)) |
| E7 | 벤더 비종속성 검증 | OpenSSL 3.x + BoringSSL 양쪽 동작 확인 | 둘 다 통과 |

비교 베이스라인:
- Cilium Hubble flow 로그 (단일 클러스터)
- Istio Envoy access log + trace-ID stitching
- Mesh mTLS 오버헤드 논문 (arXiv 2411.02267)

---

## 10. Citation 우선순위 (요약 — 상세는 RelatedWork.md §9)

**반드시 인용 (normative)**
- NIST SP 800-207 ZTA
- RFC 9334 RATS Architecture
- NIST SP 800-204A/B
- SPIFFE Specification

**반드시 비교 (closest prior art)**
- AgentSight (arXiv 2508.02736, 2025)
- TPM/Keylime K8s continuous RA (arXiv 2510.03219, 2025)
- Mira Security Passive Decrypt (산업 백서)
- Vulnerability-Driven Trust in Service Mesh (Sensors 2025)

**방법론 계보**
- Pixie eBPF TLS tracing (blog + LPC paper)
- Nitro: Tamper-Evident eBPF Logging (arXiv 2509.03821, 2025)
- CFA+ (USENIX Security 2024)

**Mesh 컨텍스트**
- Istio/Linkerd/Consul 공식 docs
- Ghavamnia et al. service mesh security survey
- CNCF TAG-Security Cloud Native Security Whitepaper v2

---

## 11. 예상 리뷰어 질문 & 대응 (요약)

상세 매트릭스는 [`RelatedWork.md §8`](./RelatedWork.md) 참조.

| 예상 질문 | 응답 요지 |
|-----------|-----------|
| AgentSight와 무엇이 다른가? | AI agent 대상 vs 본 연구는 service-mesh mTLS 감사 |
| Cilium Hubble로 충분하지 않나? | Hubble은 단일 클러스터 flow+label, handshake 난수·cross-observer 재결합 없음 |
| SPIRE audit log로 충분한가? | SPIRE는 issuance audit. Usage attestation은 공백 |
| Connection pooling이 심하면 감사 비게 되지 않나? | Cert rotation(기본 24h) 시 재핸드셰이크, 그리고 pool eviction 정책도 함께 제시 |
| Enforcement를 안 하는 이유? | NIST 800-204A/B의 "정책 시행과 감사 증거 분리" 권고 구현 |
| 성능 오버헤드는? | §7 정량 측정 (측정 중) |
| 사이드카 대신 커널을 믿는 이유? | 커널 침해는 이미 게임 오버 시나리오; agent 중 최소 한쪽만 정직해도 orphan 생성 |

---

## 12. 현재까지 확정된 것 / 미정인 것

### 확정
- 제목 (국문/영문) — 4-키워드 압축 버전 (Zero-Trust · 서비스 메시 · eBPF · mTLS 세션 감사)
- 핵심 문장 (국문/영문)
- 위협 모델
- 3단계 상관분석 알고리즘 (단, 구현상 Stage 1 grouping 미적용 — ANALYSIS.md H-1 이슈)
- 3대 핵심 어휘 (Declared / Evidenced / Attestable)
- 기여 4개
- 관련 연구 4축 분류
- 4축 교집합이 공백임

### 미정 / 측정·결정 대기
- 평가 §7의 실제 수치 (E1–E7)
- 투고 대상 학회/저널 (국내: KIISC / KIPS / KICS 중 선택)
- ANALYSIS.md의 3대 이슈 해소 여부 (H-1 Stage 1 grouping, H-2 PeerSVID 미수집, M-1 cert_ptr 미활용)
- Design.md §10의 L7 확장(eStitch 조인) 범위 (본 논문 포함 vs 후속)
- 영문 동시 투고 여부 (IEEE/ACM 저널)
- 공개 repository 라이선스 및 artifacts 제출 전략

---

## 13. 피드백 요청 포인트

다음 항목에 대해 피드백을 받으면 좋을 부분:

1. **제목의 길이·가독성**: §1.1 Primary가 적절한가? 더 줄여야 하는가?
2. **Abstract의 분량과 순서**: 문제 → 접근 → 평가 → 의의 순서가 맞는가?
3. **기여 4개의 강도**: #1–#4 중 더 강조하거나 축약할 항목?
4. **위협 모델의 경계**: §6.2 "다루지 않음"에 추가할 항목?
5. **평가 계획의 우선순위**: E1–E7 중 논문에 반드시 넣어야 하는 최소 셋?
6. **투고 대상**: 국문지(KIISC/KIPS/KICS) vs 국제학회(USENIX/NDSS/CCS) 병행 여부?
7. **용어 선택**: "런타임 실증" vs "런타임 검증" 최종 확정?
8. **구현 이슈 해결 시점**: ANALYSIS.md H-1/H-2/M-1을 논문 투고 전 해소 범위?

---

## 관련 문서

- [`Design.md`](./Design.md) — 아키텍처 및 컴포넌트 상세 설계
- [`ANALYSIS.md`](./ANALYSIS.md) — 현재 구현과 문서 간 불일치 분석
- [`RelatedWork.md`](./RelatedWork.md) — 4축 선행 연구 조사
- [`README.md`](./README.md) — 프로젝트 개요 및 재현 방법
- [`STATUS.md`](./STATUS.md) — 구현 현황 체크리스트

# KCC_PoC — 설계 의도대로 완성된 디자인 및 동작 흐름

> **전제**: H-1(Stage 1 grouping 누락), H-2(PeerSVID 미수집), M-1(cert_ptr 미활용), 문서 오류들이 모두 수정되어 **README/ARCHITECTURE 문서가 곧 실장(實裝)**이라는 가정 하에 정리한 설계도.
>
> 본 문서는 "이 레포가 원래 되려고 한 모습"을 서술한다. 현재 코드의 실제 상태와의 간극은 `ANALYSIS.md` 참조.

---

## 1. 설계 철학

**"선언된 zero-trust → 증명 가능한 zero-trust"**

서비스 메시가 mTLS를 강제한다고 *선언*해도, 각 클러스터의 관측 도구는 자기 쪽 반쪽 세션(half-session)만 본다. 이 PoC는 **두 클러스터에서 독립적으로 관측한 암호학적 증거를 재결합**해 하나의 감사 레코드로 만들고, 재결합에 실패한 half는 "관측 비대칭 = 보안 시그널"로 기록한다.

### 핵심 불변량 3가지
1. **SPIFFE URI**는 클러스터 경계를 넘어서도 바뀌지 않는 유일 ID.
2. **client_random (256b) + server_random (256b) = 512b 엔트로피**는 세션당 전역 유일.
3. 두 관측 경로(호출측 클러스터, 피호출측 클러스터)가 모두 동일한 세션에 대해 동일한 randomness를 본다.

---

## 2. 컴포넌트 구성

```
┌────────────────────── Cluster N (N = 1..K) ──────────────────────┐
│  Workload Pod ── mTLS ─► Peer Pod                                │
│      │                                                           │
│  ┌───┴────────────────────────────────────────────────────────┐  │
│  │  Node (hostPID, privileged)                                │  │
│  │  ┌──────────────────────────────────────────────────────┐  │  │
│  │  │ tls-audit-agent (DaemonSet)                          │  │  │
│  │  │                                                      │  │  │
│  │  │  [Kernel eBPF]                                       │  │  │
│  │  │   uprobe  SSL_do_handshake → save SSL* per thread    │  │  │
│  │  │   uretprobe SSL_do_handshake (ret==1) → emit event   │  │  │
│  │  │        │                                             │  │  │
│  │  │        ▼ ringbuf (4 MB)                              │  │  │
│  │  │  [Userspace Go]                                      │  │  │
│  │  │   CertResolver (5 modes)                             │  │  │
│  │  │   HalfSessionEvent 빌드                              │  │  │
│  │  │   JSONL stdout + HTTP POST /events                   │  │  │
│  │  └───────────────────────┬──────────────────────────────┘  │  │
│  └──────────────────────────┼─────────────────────────────────┘  │
└─────────────────────────────┼────────────────────────────────────┘
                              │ (HalfSessionEvent JSON)
                              ▼
              ┌────────────────────────────────────┐
              │      kcc-correlator (Deployment)   │
              │                                    │
              │  HTTP API (:8080)                  │
              │    POST /events    ← 수집          │
              │    GET  /audit     ← 조회          │
              │    GET  /orphans   ← 보안 시그널   │
              │    GET  /stats     ← 계측          │
              │                                    │
              │  CorrelationEngine                 │
              │    Stage 1: identity pair grouping │
              │    Stage 2: randomness match       │
              │    Stage 3: bidir identity verify  │
              │                                    │
              │  AuditStore (SQLite WAL)           │
              │    audit_records / orphan_events   │
              └────────────────────────────────────┘
```

| 컴포넌트 | 배포 단위 | 책임 | 의존 |
|----------|-----------|------|------|
| **tls-audit-agent** | K8s DaemonSet (노드당 1개, privileged+hostPID) | TLS handshake 증거 캡처, SPIFFE identity 추출, Correlator 전송 | Linux 5.8+ BTF, libssl/BoringSSL 존재 |
| **kcc-correlator** | K8s Deployment (클러스터-외부 중앙 서비스) | 2단계 상관분석, orphan 감지, 감사 DB 관리, HTTP API | SQLite, 모든 agent에서 L4 도달 가능 |
| **common/** | Go/BPF 공유 라이브러리 | `HalfSessionEvent`, `AuditRecord` 타입, `ev_hdr_t`, FNV-1a 해시 (eStitch 호환) | — |

---

## 3. 데이터 모델

### HalfSessionEvent — 노드당 한 건씩 생성되는 관측 증거

```go
type HalfSessionEvent struct {
    // 메타
    ClusterID string   NodeName string   Timestamp uint64
    Role      SessionRole     // "client" | "server"
    HopRole   HopRole         // "endpoint" | "gateway_ingress" | "gateway_egress"

    // 암호학적 증거 (Stage 2 매칭키)
    ClientRandom string  // hex 32B
    ServerRandom string  // hex 32B

    // SPIFFE identity (Stage 1 그룹핑/Stage 3 검증)
    LocalSVID       string   LocalCertSerial string
    PeerSVID        string   PeerCertSerial  string

    // 프로세스 맥락
    PID uint32   Comm string   ExePath string
}
```

### AuditRecord — 두 half가 결합된 완전한 세션

```go
type AuditRecord struct {
    SessionID      string            // client_random:server_random
    Timestamp      time.Time
    ClientIdentity string            ServerIdentity string
    ClientHalf     HalfSessionEvent  ServerHalf     HalfSessionEvent
    MatchMethod    string            // "identity+randomness" | "randomness-only"
    Confidence     float64           // 1.0 / 0.85 / 0.7 / 0.3
}
```

### OrphanEvent — 매칭 실패 보안 시그널

```go
type OrphanEvent struct {
    Half       HalfSessionEvent
    DetectedAt time.Time
    Reason     string   // "ttl_expired" 등
}
```

---

## 4. 노드 측 흐름 (Agent)

### 4.1 eBPF 캡처 레이어

```
SSL_do_handshake 호출
  ├─ uprobe  ─────► ssl_entry_map[pid_tgid] = SSL*
  │                  (진입 시점 인자 저장)
  │
  └─ function body (handshake 진행)
        │
        ▼
  return → uretprobe
        │
        ├─ if ret != 1: skip (실패 handshake)
        ├─ ssl_entry_map에서 SSL* 회수
        ├─ ssl_offsets_map[0] 조회 (OpenSSL vs BoringSSL 분기)
        │
        ├─ OpenSSL 3.x:
        │    client_random = *(SSL* + 0x160)
        │    server_random = *(SSL* + 0x140)
        │    is_server     = *(SSL* + 0x38)
        │    local_cert_ptr = deref chain (SSL+0x898 → key → x509)
        │    peer_cert_ptr  = deref chain (SSL+0x918 → +0x2b8)
        │
        ├─ BoringSSL:
        │    s3 = *(SSL* + 0x30)
        │    client_random = *(s3 + 0x30)
        │    server_random = *(s3 + 0x10)   ← client보다 앞에 위치
        │    is_server     = *(SSL* + 0xa4) & 0x1
        │
        ├─ PID/TID/comm/cgroup_id 수집
        ├─ cross_node_hop_token = FNV-1a(client_random)  ← eStitch 호환
        │
        └─ ringbuf에 tls_handshake_event submit
```

오프셋 값은 BPF 바이너리에 하드코딩된 상수가 아니라 **`ssl_offsets_map` BPF map에 userspace가 쓰는 값**이다. 새 OpenSSL 버전이 나오면 재컴파일 없이 offset만 교체 가능.

### 4.2 Userspace 처리

```
ringbuf event 수신
  ├─ binary.Read로 struct 디코드
  ├─ determineRole: BPF의 role 필드 → SessionRole enum
  ├─ readExePath: /proc/PID/exe
  │
  ├─ CertResolver.ResolveLocal(pid)
  │    Mode 1: -cert-dir 지정 시 해당 디렉터리 (테스트)
  │    Mode 2: /proc/PID/root/{Istio,SPIRE,Consul,Generic} 경로 스캔
  │    Mode 3: Envoy admin API
  │              comm == "envoy" or "wrk:worker*"
  │              → nsenter -t PID -n -- curl localhost:15000/certs
  │              → JSON에서 cert_chain[].subject_alt_names[].uri 파싱
  │    Mode 4: /proc/PID/cmdline의 --cert= 인자 파싱
  │    Mode 5: /proc/PID/environ의 CERT/SSL_CERT_FILE 변수
  │
  ├─ CertResolver.ResolvePeer(pid, peer_cert_ptr)   ← M-1 해소 후
  │    /proc/PID/mem + X509 DER 오프셋으로 peer cert 복원
  │    → ExtractSPIFFE(cert) → PeerSVID
  │    (실패 시 빈 값 → correlator에서 교차 추론으로 fallback)
  │
  ├─ HalfSessionEvent 완성
  ├─ JSONL → stdout (관측성)
  └─ -correlator-url 지정 시 → HTTP POST /events (비동기 goroutine)
```

**per-PID 캐시**: SPIFFE 추출은 비싸므로 PID 단위로 캐싱. Cert rotation(기본 24h)을 반영하기 위해 TTL 동반(추후 개선 항목).

---

## 5. Correlator 흐름

### 5.1 수신 경로

```
POST /events (HalfSessionEvent JSON)
  ├─ body 디코드 + 유효성 검사 (client_random/server_random 각 64 hex chars)
  ├─ stats.HalvesReceived++
  └─ engine.Submit(ev)
        │
        ▼  (아래 3-stage)
  응답: 202 Accepted (pending) or 201 Created (매칭 완료 AuditRecord)
```

### 5.2 3-Stage 상관분석 (Submit 내부)

```
┌─────────────────────────────────────────────────────────┐
│ Stage 1: Identity Pair Grouping                         │
│                                                         │
│  pairKey = ev.IdentityPair()                            │
│    client half → "local_svid -> peer_svid"              │
│    server half → "peer_svid  -> local_svid"   (역전)    │
│    → 같은 세션의 두 half가 동일 pairKey로 정규화        │
│                                                         │
│  pending[pairKey]은 해당 pair의 미매칭 half들 슬롯      │
│  → O(|pair당 pending|) 탐색 공간으로 축소               │
│                                                         │
│  if pairKey not in pending:                             │
│     pending[pairKey] = { sessionKey: this half }        │
│     return (202 Accepted, pending)                      │
└────────────────────┬────────────────────────────────────┘
                     │ 같은 pair에 기존 half가 있음
                     ▼
┌─────────────────────────────────────────────────────────┐
│ Stage 2: Randomness Match                               │
│                                                         │
│  sessionKey = client_random + ":" + server_random       │
│  candidate = pending[pairKey][sessionKey]               │
│                                                         │
│  if candidate exists → Stage 3                          │
│  else → 새 half로 저장 (같은 pair지만 다른 세션)        │
│                                                         │
│  512bit 매칭이므로 충돌 확률 ≈ 2^-512                   │
└────────────────────┬────────────────────────────────────┘
                     │ 세션 확정
                     ▼
┌─────────────────────────────────────────────────────────┐
│ Stage 3: Bidirectional Identity Validation              │
│                                                         │
│  client.PeerSVID  == server.LocalSVID  AND              │
│  client.LocalSVID == server.PeerSVID                    │
│                                                         │
│  ┌─────────────────────────────┬─────────────┐          │
│  │ 양방향 일치                 │ conf = 1.0  │ 정상     │
│  │ peer SVID 한쪽 누락         │ conf = 0.85 │ SDS      │
│  │ local SVID 한쪽 누락        │ conf = 0.7  │ 운영이슈 │
│  │ 양쪽 다 있으나 불일치       │ conf = 0.3  │ ⚠ 위협   │
│  └─────────────────────────────┴─────────────┘          │
│                                                         │
│  AuditRecord 생성 → store.InsertAuditRecord             │
│  pending에서 제거                                       │
│  stats.SessionsMatched++ / IdentityErrors++             │
└─────────────────────────────────────────────────────────┘
```

### 5.3 Orphan 감지 (reap loop)

```
매 ttl/2 주기 (기본 15s)마다:
  for (pairKey, sessionKey, half) in pending:
      if now - half.receivedAt > ttl:
          orphan = { Half: half, DetectedAt: now, Reason: "ttl_expired" }
          orphanCh ← orphan
          pending에서 제거

별도 goroutine:
  for orphan in orphanCh:
      store.InsertOrphan(orphan)
      stats.OrphansDetected++
```

**Orphan의 의미**
- 양쪽 agent가 정상이라면 모든 mTLS 세션은 두 번 관측되어야 한다.
- 한쪽만 보고된 세션 = (a) 반대쪽 agent 다운, (b) 한쪽만 성공한 일방적 handshake, (c) **한쪽 agent가 보고를 억제당한 침해**.

즉 orphan 카운터는 "zero-trust 주장 위반 감지기" 역할을 한다.

### 5.4 저장 및 조회

```
audit_records (SQLite, WAL)
  session_id PK | timestamp | client_identity | server_identity
                | match_method | confidence | client_half(JSON) | server_half(JSON)
  인덱스: timestamp, client_identity, server_identity

orphan_events
  id PK | detected_at | reason | half_event(JSON)
  인덱스: detected_at

API:
  GET /audit?client=spiffe://...&server=spiffe://...&limit=N
  GET /orphans?limit=N
  GET /stats  → {halves_received, sessions_matched, orphans_detected,
                 identity_errors, pending_count, total_records}
  GET /health
```

---

## 6. End-to-End 시나리오 (Istio multi-primary)

```
[cluster1] sleep Pod
    │ 1. HTTP 요청
    ▼
[cluster1] Envoy sidecar (client)
    │ 2. mTLS handshake: Envoy(client) ↔ 상대 cluster의 서버
    │    SSL_do_handshake 호출
    │    ┌──────────────────────────────────────────┐
    │    │ cluster1 Node의 agent:                   │
    │    │  ev{role=client, cr=X, sr=Y,             │
    │    │     local_svid=spiffe://cluster.local/   │
    │    │          ns/sample/sa/sleep,             │
    │    │     peer_svid=spiffe://cluster.local/    │
    │    │          ns/sample/sa/helloworld}        │
    │    │  → POST /events                          │
    │    └──────────────────────────────────────────┘
    │
    ├─[east-west gateway / direct pod IP] cross-cluster routing ─
    │
    ▼
[cluster2] Envoy sidecar (server) → helloworld-v2 Pod
    │    SSL_do_handshake 호출
    │    ┌──────────────────────────────────────────┐
    │    │ cluster2 Node의 agent:                   │
    │    │  ev{role=server, cr=X, sr=Y,             │
    │    │     local_svid=spiffe://cluster.local/   │
    │    │          ns/sample/sa/helloworld,        │
    │    │     peer_svid=spiffe://cluster.local/    │
    │    │          ns/sample/sa/sleep}             │
    │    │  → POST /events                          │
    │    └──────────────────────────────────────────┘

[correlator]
    Stage 1: 두 이벤트 모두
             pairKey = "spiffe://.../sleep -> spiffe://.../helloworld"
    Stage 2: sessionKey "X:Y" 매칭 → 확정
    Stage 3: peer/local 교차 검증 → 일치 → confidence 1.0
    → AuditRecord 저장, 201 Created 응답
```

**만약 cluster2 agent가 침해되어 이벤트를 억제한다면:**
- cluster1의 half만 도착 → pending에 30s 대기
- TTL 만료 → OrphanEvent("ttl_expired")로 기록
- 운영자는 `GET /orphans`로 감지, "cluster2에서 관측되지 않은 세션 존재"를 경보화

---

## 7. eStitch_PoC와의 상호운용성

문서가 명시한 공통점:
- `common/bpf/common_types.bpf.h`의 `ev_hdr_t`, FNV-1a 헬퍼가 동일 레이아웃.
- `cross_node_hop_token = FNV-1a(client_random)` 값이 eStitch R2-L7-mesh의 동명 계산과 일치 → **KCC의 TLS 세션 레코드와 eStitch의 L7 hop 레코드를 동일 토큰으로 조인 가능**.
- 둘 다 JSONL stdout.
- `hop_role` 필드를 공유 → full paper 확장 시 gateway_ingress/egress hop이 추가돼도 스키마 호환.

즉 KCC는 eStitch 위에 **"암호학적 세션 레이어"** 를 얹는 모듈로 설계되어 있다.

---

## 8. 배포/운영 관점 요약

| 측면 | 선택 | 이유 |
|------|------|------|
| Agent 배포 | DaemonSet, `hostPID=true`, `privileged=true`, `SYS_ADMIN/PTRACE/NET_ADMIN` | `/proc/PID/*` 전체 접근, uprobe attach, nsenter 필요 |
| Offset 관리 | BPF map(`ssl_offsets_map`)으로 런타임 주입 | TLS 라이브러리/버전 업그레이드에 재컴파일 불필요 |
| Correlator | 단일 Deployment + PVC | 중앙집중 상관분석. 수평 확장이 필요하면 pairKey 기반 샤딩 가능 (현재는 단일 인스턴스) |
| 전송 | Agent → Correlator HTTP POST (비동기) | agent 장애가 correlator를 막지 않고, correlator 장애가 agent 캡처를 막지 않음 |
| 실패 모드 | TTL-based orphan | 이벤트 유실을 "보안 시그널"로 승격 — 단순 로그 누락과 구분 |
| 관측성 | `/stats`, JSONL stdout, zap 로거(stderr) | 표준 K8s 로깅 스택과 호환 |

---

## 9. 한 문장으로

**"양쪽 클러스터의 eBPF agent가 TLS handshake 시점에 (identity, randomness, 프로세스 맥락)을 기록 → 중앙 correlator가 identity pair로 후보를 좁히고, 512비트 randomness로 세션을 확정하고, 양방향 identity로 무결성을 검증한 뒤, 매칭 실패를 관측 비대칭 시그널로 기록하는 감사 파이프라인."**

---

## 10. 추가 구현 과제 — 워크로드/L7 맥락 보강

### 10.1 문제 정의

현재 설계에서 TLS handshake를 관측하는 프로세스는 **Envoy 사이드카**다. 그래서 다음 한계가 있다.

- `comm` / `exe_path` / `argv`는 언제나 `envoy` — **앱의 의도를 알 수 없음**
- "client가 무슨 요청을, server가 무슨 핸들러로 받았는가"는 사이드카 내부의 **복호화된 L7 payload**에 들어있고, KCC는 그걸 보지 않음
- 앱 ↔ 사이드카 사이는 loopback 평문 (Istio 127.0.0.6, Linkerd UDS) — **여기에 원본 명령/요청이 존재**

원래 목적은 "세션 결합 + 검증"에 더해 "client/server가 어떤 동작으로 이 세션을 발생시켰는지"까지 기록하는 것이므로, 현재 관측 포인트만으로는 부족하다.

### 10.2 보강해야 할 3개 레이어

| 레이어 | 정보 | 현재 KCC | 필요한 것 |
|--------|------|----------|-----------|
| **Pod/Workload ID** | deploy / sa / labels | comm=envoy만 | 사이드카 ↔ 앱 프로세스 연결, K8s 메타 조회 |
| **L7 Semantics** | HTTP method/path, gRPC svc.method, status | 없음 | 사이드카 내부 또는 loopback에서 L7 추출 |
| **Workload Action** | 앱 프로세스 argv / exe, trigger | 없음 | 앱 프로세스 레벨 관측 |

### 10.3 접근법 4가지

#### A. eStitch L7-mesh 조인 (이미 설계에 내장됨) — 권장

README §9가 명시하듯 `cross_node_hop_token = FNV-1a(client_random)`은 **eStitch_PoC R2-L7-mesh**의 동일 토큰과 join key 역할을 하도록 설계되어 있다.

- eStitch가 loopback L7 트래픽(앱↔사이드카)에서 `{method, path, grpc_method}` + `cross_node_hop_token` 기록
- KCC가 mTLS handshake에서 `{identity, randomness, cross_node_hop_token}` 기록
- Correlator가 **동일 토큰으로 두 레코드를 조인**

- 장점: KCC 자체는 변경 최소. 역할 분리(세션=KCC, 의미=eStitch)가 깔끔
- 단점: eStitch 배포/통합 필요

#### B. Envoy Access Log Service (ALS) 수신

Envoy는 access log에 `request.method`, `request.path`, `response.code`, `upstream_cluster`, `downstream_peer_san`, `connection_id`, `start_time`을 포함해 gRPC/JSONL로 스트리밍 가능.

```text
mTLS session (KCC)  ←─── join by (identity_pair, 5-tuple or 시간창) ───→  ALS 엔트리 (L7)
```

- 장점: 코드 변경 없이 Envoy 설정만으로 가능. `x-request-id`로 양쪽 cluster ALS를 묶으면 앱 요청 단위 분산 추적까지 가능
- 단점: Correlator에 gRPC ALS 수신기 신설 필요. 시간창 매칭의 모호성. Istio EnvoyFilter 설정 필요

#### C. 앱 측 eBPF 관측 추가 (KCC 내부 확장)

KCC agent에 훅을 추가해 **앱 프로세스의** loopback 쓰기를 본다.

- `tcp_sendmsg` / `tcp_recvmsg` kprobe + `sk->dst_addr == 127.0.0.6` 필터 (Istio) — loopback 평문
- 또는 앱 언어별 HTTP 라이브러리 uprobe
- 같은 pid_tgid의 몇 ms 이내 `SSL_do_handshake` 이벤트와 correlate → **앱 요청 ↔ mTLS 세션** 1:1 맵
- `HalfSessionEvent`에 `AppIntent { Method, Path, SrcPID, SrcComm }` 필드로 추가

- 장점: Envoy 설정 비의존. 자체 완결성
- 단점: HTTP/2 바이너리 파싱은 eBPF에서 취약. Go stdlib 등 언어별 TLS 우회 시 별도 훅 필요. eStitch와 기능 중복

#### D. 프로세스/Pod 메타 Enrichment (최소 보강)

즉시 투입 가능한 **보조** 보강.

1. **사이드카 → 앱 프로세스 해결**: `/proc/PID/net/tcp`에서 사이드카가 loopback 서버로 accept한 소켓의 peer port를 찾고, `/proc/*/net/tcp`에서 동일 inode를 가진 프로세스로 역색인 → 앱 PID 확보
2. **K8s API로 pod metadata 조회**: pod IP → `{namespace, deploy, labels, owner}` → `HalfSessionEvent`에 추가
3. **앱 프로세스의 argv/cmdline 캡처**: `/proc/APP_PID/cmdline`

- 장점: 최소 "sleep deploy → helloworld-v2 deploy"라는 워크로드 레벨 레코드는 확보
- 단점: L7 action은 여전히 못 봄

### 10.4 권장 조합

논문 완결성과 구현 비용을 모두 고려할 때 다음 레이어링을 제안한다.

```text
[L0 세션]      KCC agent (현재)
[L1 워크로드]   Option D (K8s meta + 앱 PID 추적)    ← 즉시, 난이도 낮음
[L2 의미]      Option A (eStitch 조인)                ← 이미 설계된 공식 경로
              또는 Option B (Envoy ALS)               ← Istio 환경 빠른 수용
```

### 10.5 구체적 작업 항목

1. `common/types/types.go`의 `HalfSessionEvent`에 워크로드 맥락 필드 추가

    ```go
    type WorkloadCtx struct {
        AppPID       uint32
        AppComm      string
        AppArgv      []string
        PodNamespace string
        PodName      string
        Deploy       string
        Labels       map[string]string
    }
    ```

2. Agent에 **"사이드카 → 앱 PID 해결기"** 추가
   - loopback inode 기반, `/proc/net/tcp` 파싱
   - 캐시 키: `(sidecar_pid, loopback_fd)`
   - 새 파일 `agent/sidecar_resolver.go` 권장

3. **K8s metadata enrichment**를 Correlator 쪽에 배치
   - client-go로 `Pod` / `ReplicaSet` / `Deployment` 조회
   - Agent 권한 요구 축소 (K8s API 토큰을 DaemonSet이 아닌 Correlator만 소유)
   - pod IP → metadata 캐시 (TTL 수 분)

4. `AuditRecord`에 L7 필드 추가

    ```go
    type L7Context struct {
        Method      string   // HTTP GET/POST, gRPC ...
        Path        string
        GrpcMethod  string
        RequestID   string   // x-request-id
        StatusCode  int
    }
    ```

    채우는 소스는 A(eStitch) 또는 B(ALS) 중 선택.

5. Correlator에 **세 번째 join 단계** 추가
   - 기존 3-stage는 "identity pair → randomness → bidir validation"
   - 여기에 **Stage 4: L7 enrichment** 추가
   - 조인 키: `(identity_pair, cross_node_hop_token)`
   - 입력: eStitch L7 레코드 스트림 또는 ALS 엔트리
   - 결과: `AuditRecord`에 `L7Context` 채움

6. 새 API 엔드포인트

    ```text
    GET /audit/{session_id}/l7      → L7 엔트리 목록
    GET /workload?deploy=<name>     → 특정 Deployment가 참여한 세션 목록
    ```

7. 매니페스트 업데이트
   - Correlator에 ServiceAccount + ClusterRole (pods/replicasets/deployments get/list/watch)
   - Agent DaemonSet에 eStitch agent와의 공존 설정 또는 ALS EnvoyFilter

### 10.6 데이터 흐름 (확장 후)

```text
Workload Pod                          Sidecar                 Peer Cluster
  │  ┌──[eStitch L7-mesh]──┐            │                        │
  │  │ loopback 평문 관측   │            │                        │
  │  │ → hop_token+method  ├───────────►│                        │
  │  └─────────────────────┘            │                        │
  │                                     │                        │
  │              [KCC agent]            │                        │
  │              SSL_do_handshake ──────┤─── mTLS handshake ─────┤
  │              → hop_token+identity   │                        │
  │                                     │                        │
  │              [sidecar→app 해결기]    │                        │
  │              → AppPID,Argv,K8s meta │                        │
  │                                                             │
  └──────────── POST /events (확장된 HalfSessionEvent) ───────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │ Correlator          │
                    │ Stage 1: identity   │
                    │ Stage 2: randomness │
                    │ Stage 3: bidir      │
                    │ Stage 4: L7 enrich  │ ← hop_token + identity_pair
                    │                     │
                    │ AuditRecord +       │
                    │   WorkloadCtx +     │
                    │   L7Context         │
                    └─────────────────────┘
```

### 10.7 한 줄 요약

**세션의 "신원"은 KCC가, "의미"는 eStitch(또는 Envoy ALS)가, "워크로드 맥락"은 Agent의 `/proc` + Correlator의 K8s API가 분담**하고, 세 데이터 소스를 **`cross_node_hop_token` + SPIFFE pair**로 조인하여 하나의 감사 레코드가 "누가(SPIFFE) + 어떤 앱/배포(K8s meta) + 무엇을(HTTP method/path) + 성공/실패(status)"까지 포함하도록 확장한다.

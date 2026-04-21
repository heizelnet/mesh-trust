# README vs 구현 분석 (Code Audit)

분석일: 2026-04-20
대상 커밋: /home/boan/projects/kcc_poc (git 미추적)
기준 문서: `README.md`, 보조 `STATUS.md`, `agent/ARCHITECTURE.md`, `correlator/ARCHITECTURE.md`

---

## 1. 요약

전반적으로 README가 제시한 아키텍처의 **골격은 충실히 구현**되어 있다. eBPF uprobe/uretprobe 훅, OpenSSL 3.x / BoringSSL 듀얼 오프셋, CertResolver 5-mode, Correlator HTTP API, SQLite 저장소, DaemonSet/Deployment 매니페스트, eStitch 호환 헤더, 로컬/Istio 테스트 경로 모두 코드 상 존재한다.

단, **문서가 선언한 것과 실제 동작이 어긋나는 지점이 3건, 죽은 코드/필드가 5건, 문서 오류 3건**이 있다. 핵심 위험은 "Stage 1 identity grouping이 실제로는 수행되지 않음"과 "PeerSVID가 영구적으로 빈 값이어서 문서의 confidence=1.0 시나리오가 실질적으로 도달 불가"라는 두 가지다.

---

## 2. README 주장별 대조

### 2.1 일치하는 항목 (✓)

| README 주장 | 근거 코드 |
|-------------|-----------|
| uprobe + uretprobe on `SSL_do_handshake` | `agent/main.go:92,101`, `agent/bpf/tls_audit.bpf.c:20,39` |
| 성공 핸드셰이크(ret==1)만 처리 | `tls_audit.bpf.c:42-43` |
| client_random + server_random = 512bit 매칭키 | `types.go:59-63` `SessionKey()`, `engine.go:70` |
| OpenSSL 3.x offsets (0x140/0x160/0x38/0x898/0x918/0x2b8) | `tls_audit.bpf.h:28-42` |
| BoringSSL offsets (s3+0x10 server, s3+0x30 client, ssl+0xa4 bit0) | `tls_audit.bpf.h:49-55`, `main.go:230-232` |
| `-correlator-url` 플래그 자동 POST | `main.go:35,118-122,206-224` |
| SPIFFE 추출: 파일/환경변수/Envoy admin API | `certresolver.go:111-190` |
| nsenter 기반 Envoy `/certs` 접근 | `certresolver.go:333-358` |
| Envoy comm `wrk:worker_N` 인식 | `certresolver.go:337` |
| FNV-1a cross_node_hop_token (eStitch 호환) | `common_types.bpf.h:72-80`, `tls_audit.bpf.h:139-146` |
| `ev_hdr_t` 공유 헤더 (eStitch 호환) | `common_types.bpf.h:44-53` |
| JSONL stdout 출력 | `main.go:137,180` |
| `hop_role=endpoint` 필드 (gateway 확장 대비) | `main.go:160`, `types.go:14-20` |
| Correlator `POST /events`, `GET /audit`, `/orphans`, `/stats`, `/health` | `correlator/main.go:50-134` |
| SQLite WAL 모드 + 3개 인덱스 | `store.go:21,34-56` |
| Orphan TTL reap loop (기본 30s, ttl/2 주기) | `engine.go:173-214`, `main.go:21` |
| K8s DaemonSet (privileged, hostPID, hostNetwork) | `deploy/agent-daemonset.yaml:17-45` |
| Correlator Deployment + Service + PVC | `deploy/correlator-deployment.yaml` |
| scripts/test-mtls.sh가 PKI→agent→python mTLS→correlator 전 경로 수행 | `scripts/test-mtls.sh` 전체 |

### 2.2 어긋나는 항목 (✗)

#### [H-1] **Stage 1 identity grouping은 "문서상 존재, 코드상 없음"** (High)

- README 아키텍처 다이어그램(L41) 및 `correlator/ARCHITECTURE.md` §2.1은 **"Stage 1: SPIFFE identity pair로 후보 그룹핑하여 탐색 공간 축소"**를 명시한다.
- 실제 `engine.go:69-95`의 pending map 키는 `SessionKey() = client_random + ":" + server_random`이다. Identity pair는 **매칭 후 validation(Stage 3)에만** 사용된다.
- `types.go:65-74`에 정의된 `IdentityPair()` 헬퍼는 **프로젝트 전체에서 호출되지 않는 죽은 코드**다(grep 결과 0 참조).
- 결과적으로 문서가 기술한 2단계 상관분석의 "1단계"는 실제로 수행되지 않는다. 512bit 엔트로피가 이미 전역 유일하기 때문에 기능적 버그는 아니지만, **논문 스토리와 실제 알고리즘이 다르다**는 점은 학술적 주장에 치명적이다.

#### [H-2] **PeerSVID/PeerCertSerial이 끝까지 빈 값 → confidence 1.0 사실상 도달 불가** (High)

- `agent/main.go:171-173`은 `ResolveLocal()`만 호출하고 `PeerSVID`/`PeerCertSerial`은 절대 설정하지 않는다.
- `certresolver.go:30-31` 주석 자체가 `peerSVID`를 "not obtainable from files, only from handshake"로 인정한다.
- `engine.go:116-143`의 `ValidateIdentityPair()`는 `client.PeerSVID == server.LocalSVID && client.LocalSVID == server.PeerSVID`를 요구한다. PeerSVID가 항상 ""이므로 양방향 비교는 **모든 세션에서 불일치(identityValid=false)** → peerMissing 브랜치 → `confidence=0.85`.
- 따라서 `correlator/ARCHITECTURE.md` §3의 "양방향 일치 → confidence=1.0" 행과 `STATUS.md #6`의 "confidence 1.0" 기록은 **실제 런타임에서 재현 불가능**하다.
- 반면 README "알려진 제한사항" 표의 "Peer SVID: 현재 local SVID만 추출"과 `STATUS.md #12` "Peer SVID 누락 시 confidence=0.85"는 현실과 일치한다 — **동일 주제에 대해 세 문서가 서로 다른 사실을 주장**.

#### [M-1] **BPF가 캡처한 `local_cert_ptr`/`peer_cert_ptr`를 userspace가 읽지 않음** (Medium)

- `tls_audit.bpf.c:118-140`은 OpenSSL 경로에서 X509 포인터 2개를 이벤트에 기록한다.
- `agent/main.go`의 `HalfSessionEvent` 빌드 로직(154-177)은 이 포인터 2개를 **참조조차 하지 않는다**. 즉 `/proc/PID/mem`으로 DER을 읽어 peer SVID를 확정하는 경로가 구현되지 않았다.
- `agent/ARCHITECTURE.md:78`은 X509 DER 버퍼 탐색이 segfault로 실패했음을 기록하지만, 포인터 캡처 자체는 유지되고 있다. **[H-2]의 근본 해결책이 여기 있지만 미완.**

### 2.3 문서 오류 (✗ docs-only)

#### [L-1] `agent/ARCHITECTURE.md:94` "INSTANCE_IP (pod IP) 추출"
실제 `certresolver.go`는 `/proc/PID/environ`에서 INSTANCE_IP를 읽지 않는다. nsenter로 바로 `localhost:15000/certs`에 접근한다.

#### [L-2] `certresolver.go:179` 주석 "Mode 4"가 중복
164행 cmdline 파싱이 "Mode 4", 179행 environ 파싱이 다시 "Mode 4"로 표기. `agent/ARCHITECTURE.md`는 Mode 4/Mode 5로 정리되어 있으므로 주석을 "Mode 5"로 수정 필요.

#### [L-3] `correlator/ARCHITECTURE.md:99-100` 행오류
"role 불확실성 처리 ... eBPF 수정 후: `ssl->server` 필드로 정확한 role 판별 가능"은 이미 적용된 사실이므로 "미래형" 표현이 오해를 유발. 현재형으로 수정 권장.

---

## 3. 기타 코드 품질 관찰

### 3.1 설계/로직

| 항목 | 위치 | 비고 |
|------|------|------|
| `AuditRecord.SessionID`가 client_random만 사용 | `engine.go:147` | 문서의 "512bit 세션키" 주장과 표기상 불일치. 256bit여도 충돌은 무시 가능하지만 consistency 차원에서 `client_random + ":" + server_random`로 통일하면 깔끔. |
| `AuditRecord.MatchMethod`가 항상 고정 문자열 `"identity+randomness"` | `engine.go:153` | peerMissing/localMissing 브랜치에서도 동일 — 필드가 사실상 의미 없음. `"randomness"` / `"identity+randomness"` 등으로 분기하면 audit DB 활용도 상승. |
| `parseSPIFFEFromEnvoyCertsBytes`는 첫 SPIFFE URI 반환 | `certresolver.go:362-385` | Envoy `/certs`는 inbound+outbound 여러 cert를 노출. 첫 번째가 항상 원하는 leaf라는 보장 없음. workload 특정 필터(예: role에 따른 선택) 고려 여지. |
| orphan 채널 full 시 silent drop | `engine.go:208-212` | drop 자체에 대한 통계/카운터가 없어 관측 불가. `stats.OrphanDropped`를 추가하면 보안 시그널 누락을 감지 가능. |
| 캐시 TTL 없음 | `certresolver.go:98` | `STATUS.md #19`가 인정. 장기 실행시 PID 재사용 + 메모리 누적 이슈. |
| `InsertAuditRecord`가 `INSERT OR REPLACE` | `store.go:76` | 동일 session_id 재전송 시 덮어쓰기. Agent restart 후 재전송 등 멱등성 기대라면 OK, 하지만 "수정 감지" 기회를 놓침. |

### 3.2 동시성/안전성

- `engine.mu` + `stats.mu` 분리 잠금 순서 일관 (Submit, reapExpired 모두 engine→stats) → 데드락 위험 없음. ✓
- `rd.Close()`가 signal handler와 defer 양쪽에서 호출될 수 있으나 `ringbuf.Reader.Close()`는 멱등이므로 문제없음. ✓

### 3.3 배포/운영

- `deploy/agent-daemonset.yaml`은 `/host/proc` 마운트만 하고, agent 컨테이너 안에서 `/proc/PID/root`, `/proc/PID/ns/net` 등을 사용하려면 진입 경로가 수정돼야 함(현재 `main.go`는 `/proc/%d/...` 하드코딩). K8s 실배포 시 pathPrefix 환경변수나 마운트 경로 조정 필요.
- 매니페스트에 `-correlator-url` 플래그가 빠져 있음 → 실배포시 agent가 stdout JSONL만 뿌리고 correlator에는 자동 전송되지 않는다.
- `kcc-agent` ServiceAccount만 생성되고 ClusterRole/RoleBinding 없음 → hostPID/privileged 사용은 되지만, PodSecurityPolicy/PSA가 baseline 이상이면 거부될 수 있음.

### 3.4 테스트

- `scripts/test-mtls.sh`는 agent가 stdout으로 JSONL을 뿌린 뒤, 쉘이 `curl`로 correlator에 POST하는 구조. README의 "Agent→Correlator 자동 전송" 검증 경로와 중복 경로가 모두 있다 — 스크립트가 새 `-correlator-url`도 사용하도록 확장하면 회귀 방지.
- 테스트 스크립트는 한 프로세스가 client 3번, server 1번 역할을 함. 같은 PID에서 client/server 역할이 혼재 → certresolver 캐시가 처음 본 역할의 cert를 고정한다. 서버 cert만 캐시되면 client 쪽에서도 server SVID가 나올 수 있다(코드상 PID 단위 캐시). 실 테스트 성공은 Python이 server/client를 **별도 프로세스**로 실행하기 때문. 실환경에서는 PID=process 단위가 역할 단위와 일치하므로 문제없음.

---

## 4. 우선순위별 권장 조치

### Priority 1 (문서 일관성)
1. [H-1] correlator/ARCHITECTURE.md와 README 아키텍처 다이어그램을 현실에 맞게 정정하거나, `IdentityPair()`를 pending map 키로 편입해 실제 grouping을 구현.
2. [H-2] confidence 표의 "1.0"은 PeerSVID 구현 이전까지 도달 불가임을 README/ARCHITECTURE.md에 명시, 혹은 STATUS.md 항목 6을 0.85로 정정.

### Priority 2 (기능 완성)
3. [M-1] `local_cert_ptr`/`peer_cert_ptr`로 `/proc/PID/mem`에서 DER을 읽어 PeerSVID를 추출(BPF는 이미 포인터 캡처 완료). 실패 시 현재 경로(local only) 유지.
4. orphan drop 카운터, match_method 분기, session_id의 512bit 통일.

### Priority 3 (문서 정리)
5. [L-1][L-2][L-3] 수정.
6. K8s 매니페스트에 `-correlator-url` 및 Service FQDN 기본값 추가, `/proc` 마운트 경로를 agent가 인지하도록 `PROC_ROOT` 환경변수 도입.

### Priority 4 (추후 논문/벤치)
7. `STATUS.md #17` 언급된 wrk2 overhead 측정(p99, CPU) — 논문 평가에 필수.
8. certresolver 캐시 TTL + PID 소멸 감지.

---

## 5. 결론

README가 주장하는 "증명 가능한 zero-trust" PoC로서의 **기술 스택과 주요 파이프라인은 재현 가능한 수준으로 구현**되어 있다. 그러나 논문의 핵심 기여(2-stage correlation)를 코드 수준에서 재확인해 보면:

- **Stage 2(randomness) + Stage 3(validation)** 만 구현되어 있고,
- **Stage 1(identity grouping)** 은 문서상으로만 존재하며,
- **Peer SVID 자체가 수집되지 않아 Stage 3가 항상 "불완전" 판정**을 내린다.

즉 논문 본문에 기재될 알고리즘과 PoC 실행 결과 사이에 **의미 있는 gap**이 있다. 학술적 완결성을 위해서는 Priority 1–2 항목의 해소가 선행되어야 한다.

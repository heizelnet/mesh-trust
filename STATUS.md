# 구현 현황 (Implementation Status)

마지막 업데이트: 2026-04-17

## 검증 완료

| # | 항목 | 테스트 환경 | 결과 |
|---|------|-------------|------|
| 1 | eBPF uprobe/uretprobe on SSL_do_handshake | OpenSSL 3.0.13 (Python, curl) | client_random + server_random 캡처 성공 |
| 2 | eBPF uprobe/uretprobe on SSL_do_handshake | BoringSSL (Istio 1.29 Envoy) | client_random + server_random 캡처 성공 |
| 3 | Client/Server role 판별 | OpenSSL: ssl+0x38, BoringSSL: ssl+0xa4 bit0 | 정확히 판별 |
| 4 | SPIFFE URI 추출 (파일/환경변수) | Python mTLS (CERT env) | `spiffe://example.org/sa/client` 추출 성공 |
| 5 | SPIFFE URI 추출 (Envoy admin API) | Istio 1.29 sidecar (nsenter + localhost:15000/certs) | `spiffe://cluster.local/ns/sample/sa/default` 추출 성공 |
| 6 | 2단계 상관분석 | Python mTLS 3세션 | 6 half → 3 AuditRecord 매칭 (confidence 1.0) |
| 7 | Cross-cluster 트래픽 캡처 | Istio multi-primary (cluster1→cluster2 via east-west GW) | v1/v2 응답 + 이벤트 캡처 |
| 8 | 빌드 시스템 | make generate + make build | agent + correlator 정상 빌드 |
| 9 | BoringSSL server_random 정확성 | Istio 1.29 Envoy (s3+0x10) | 양쪽 클러스터에서 server_random 완전 일치 확인 |
| 10 | 512bit 세션키 매칭 | client_random + server_random | 4세션 전부 정확히 매칭 (cross-cluster 2 + local 2) |
| 11 | Agent→Correlator 자동 전송 | -correlator-url http://host:8080 | 수동 curl 없이 자동 POST + 매칭 확인 |
| 12 | Peer SVID 누락 시 confidence | SDS 환경 (peer cert 파일 없음) | confidence=0.85 (identity mismatch 아닌 incomplete로 처리) |

## 구현 완료 / 미검증

| # | 항목 | 사유 |
|---|------|------|
| 13 | Correlator orphan detection | TTL 경과 시 OrphanEvent 생성 로직 구현됨, 실환경 테스트 미수행 |
| 14 | K8s DaemonSet/Deployment 매니페스트 | YAML 작성됨, 실 배포 미수행 |
| 15 | /proc/PID/root mesh cert 경로 탐색 | Istio/SPIRE/Consul 경로 구현됨, SDS 환경에서는 admin API가 우선 |

## 미구현

| # | 항목 | 우선순위 | 비고 |
|---|------|----------|------|
| 16 | Peer SVID 추출 | Medium | 현재 local만. Correlator 매칭 후 교차 확인으로 대체 |
| 17 | Overhead 벤치마크 (wrk2) | High (논문용) | p99 latency, CPU overhead 측정 |
| 18 | Agent 로그 rotation | Medium | debug 모드에서 디스크 폭발 방지 |
| 19 | certresolver 캐시 TTL | Low | 장기 실행 시 메모리 누적 |
| 20 | Multi-hop session stitching | Future (full paper) | gateway_ingress/egress hop_role 활용 |

## 개발 과정에서 ���은 주요 문제

### 1. SSL struct offset 탐색 (해���)
OpenSSL 3.x는 내부 구조체가 opaque하여 디버그 심볼이 없다. `objdump -d`로 accessor 함수들(`SSL_get_client_random`, `SSL_is_server` 등)을 디스어셈블리하여 offset을 결정했다. X509 struct 내부의 DER 버퍼 offset은 segfault로 탐색 실패하여, 파일/API 기반 cert 추출로 전환했다.

### 2. BoringSSL vs OpenSSL 차이 (해결)
- `ssl->server` offset: OpenSSL 0x38 (int) vs BoringSSL 0xa4 (bit 0)
- client_random 접근: OpenSSL은 SSL struct에서 직접, BoringSSL은 ssl→s3 포인터를 경유
- **server_random offset 수정**: 초기에 s3+0x50으로 추정했으나, Envoy 바이너리 디스어셈블리(`tls13_server_handshake`, `ssl_client_handshake` 등)로 s3+0x10이 정확한 offset임을 확인. s3 struct 레이아웃: server_random@0x10, client_random@0x30 (server가 앞에 위치)
- Envoy comm 이름: `envoy`가 아닌 `wrk:worker_N`

### 3. Istio SDS 환경의 cert 접근 (해결)
Istio 1.29는 SDS로 인증서를 메���리에서 제공하여 파일이 없다. `nsenter -t PID -n`으로 Envoy admin API(`localhost:15000/certs`)에 접근하여 SPIFFE URI를 JSON 응��에서 추��하는 방식으로 해결.

### 4. Connection pooling (알려진 제한)
Envoy가 기존 TLS 세션을 재사용하면 새 handshake가 발생하지 않는다. Pod 재시작 또는 connection draining 시에만 새 handshake가 관측된다. 이는 설계상 제한사항으로, 실 운영에서는 cert rotation(기본 24시간) 시 새 handshake가 ���생한다.

### 5. Agent 로그 디스크 폭발 (해결)
debug ��드 agent 3개가 각 14~17GB 로그 → 디스크 100%. info 레벨 사용 권장. 향후 로그 rotation 기능 추가 필요.

### 6. openssl CLI tail-call (알려진 제한)
`openssl s_client`는 `SSL_connect` → `SSL_do_handshake`를 tail call(`jmp`)로 호출하여 uretprobe가 정상 작동하지 않는다. 실제 워크로드(Python ssl, curl, Envoy 등)는 정상 동작하므로 실용적 영향 없음.

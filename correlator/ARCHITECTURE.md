# Correlator — Architecture

## 목적

여러 노드의 Agent로부터 수신한 HalfSessionEvent를 매칭하여 완전한 AuditRecord로 재구성하는 중앙 상관분석 엔진. 미매칭 이벤트(orphan)를 보안 시그널로 감지.

## 2단계 상관분석

### Stage 1: SPIFFE Identity Pair 그룹핑

수신된 이벤트를 `(local_svid, peer_svid)` 쌍으로 그룹핑한다. 동일 워크로드 쌍 간의 통신만 매칭 후보가 된다.

현재 구현에서 peer_svid는 agent에서 직접 추출하지 않고, correlator에서 매칭 후 교차 확인한다:
- client의 `local_svid` = server의 `peer_svid` (예상값)
- server의 `local_svid` = client의 `peer_svid` (예상값)

### Stage 2: Handshake Randomness 매칭

같은 그룹 내에서 `(client_random, server_random)` 쌍으로 유일하게 매칭한다.

- client_random: 32바이트 (256비트) CSPRNG
- server_random: 32바이트 (256비트) CSPRNG
- 합계 512비트 엔트로피 → 충돌 확률 무시 가능 (2^-256)

### Stage 3: Bidirectional Identity Validation

매칭 후 양방향 identity 일치 여부를 검증한다:

```
client.PeerSVID == server.LocalSVID  AND
client.LocalSVID == server.PeerSVID
```

| 상황 | Confidence | 의미 |
|------|------------|------|
| 양방향 일치 | 1.0 | 정상 세션 |
| Peer SVID 누락 (local은 있음) | 0.85 | SDS 환경에서 peer cert 파일 미접근 (정상 운영) |
| Local SVID 누락 | 0.7 | SVID 추출 실패 (운영 이슈) |
| Identity 불일치 (양쪽 다 있으나 불일치) | 0.3 | 잠재적 보안 위협 |

## Orphan Detection

TTL(기본 30초) 내 매칭되지 않은 half-session은 OrphanEvent로 기록된다.

Orphan은 다음을 의미할 수 있다:
- **관측 비대칭**: 한쪽 클러스터의 agent가 다운
- **일방적 연결**: 한쪽만 handshake 완료 (타임아웃 등)
- **관측 에이전트 침해**: 한쪽의 agent가 이벤트를 보고하지 않음

이것이 보안적으로 의미 있는 시그널이다 — 정상 운영에서는 모든 mTLS 세션이 양쪽 모두에서 관측되어야 한다.

## API

| Endpoint | Method | 설명 |
|----------|--------|------|
| `POST /events` | POST | Agent에서 HalfSessionEvent 수신 (JSON body) |
| `GET /audit` | GET | 상관분석 완료된 AuditRecord 조회 (`?client=`, `?server=`, `?limit=`) |
| `GET /orphans` | GET | 미매칭 OrphanEvent 목록 (`?limit=`) |
| `GET /stats` | GET | 엔진 통계 (수신/매칭/orphan/identity error 카운터) |
| `GET /health` | GET | 헬스체크 |

### 예시: 이벤트 제출

```bash
curl -X POST http://correlator:8080/events \
  -H "Content-Type: application/json" \
  -d '{"cluster_id":"cluster1","role":"client","client_random":"8e31...","server_random":"995a...","local_svid":"spiffe://cluster.local/ns/sample/sa/default",...}'
```

### 예시: 감사 레코드 조회

```bash
curl http://correlator:8080/audit?limit=10
```

## 저장소

SQLite (WAL 모드):

| 테이블 | 용도 |
|--------|------|
| `audit_records` | 상관분석 완료된 세션. session_id, client/server identity, confidence, 원본 half-session JSON |
| `orphan_events` | TTL 초과 미매칭 이벤트. 탐지 시각, 사유, 원본 half-session JSON |

인덱스: timestamp, client_identity, server_identity

## 개발 과정에서의 문제와 해결

### 1. Session key 검증 부족
- **문제**: 초기 구현에서 `":"` (양쪽 모두 빈 값)만 체크 → client_random만 있는 이벤트도 통과.
- **해결**: client_random과 server_random 모두 64 hex chars (32바이트) 검증 추가.

### 2. JSON Marshal/Unmarshal 에러 무시
- **문제**: `json.Marshal()`, `json.Unmarshal()` 에러를 `_`로 무시 → 빈 데이터가 DB에 저장될 수 있음.
- **해결**: 모든 JSON 연산에 에러 핸들링 추가. Unmarshal 실패 시 해당 레코드 skip + 로그 경고.

### 3. Role 불확실성 처리
- **문제**: 양쪽 모두 `role=unknown`이면 client/server 구분 불가.
- **현재 동작**: 먼저 도착한 half을 client로, 나중을 server로 할당 (heuristic).
- **eBPF 수정 후**: `ssl->server` 필드로 정확한 role 판별 가능.

## 설정

```bash
./correlator \
  -addr :8080 \         # HTTP 리슨 주소
  -db audit.db \        # SQLite 파일 경로
  -ttl 30s \            # 미매칭 half-session TTL
  -log-level info       # 로그 레벨
```

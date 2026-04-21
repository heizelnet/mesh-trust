# TLS Audit Agent — Architecture

## 목적

노드별 eBPF 에이전트. mTLS 세션의 TLS handshake 파라미터를 캡처하고, SPIFFE identity와 프로세스 컨텍스트를 추출하여 cross-cluster 상관분석용 HalfSessionEvent를 생성한다.

## 파이프라인

```
Kernel eBPF (2 hooks on SSL_do_handshake)
  ├─ uprobe:    save SSL* pointer per thread (pid_tgid → SSL*)
  └─ uretprobe: on success (ret==1), extract:
       ├─ client_random[32], server_random[32]
       ├─ role (client/server) from ssl->server field
       ├─ PID, TID, comm
       └─ cert pointers (OpenSSL only)
    │
    ▼ (ringbuf 4MB)
Go Agent (userspace)
  ├─ binary.Read → HalfSessionEvent 변환
  ├─ /proc/{pid}/exe → exe_path
  ├─ CertResolver → local_svid (SPIFFE URI)
  │   ├─ Mode 1: --cert-dir 정적 경로 (테스트용)
  │   ├─ Mode 2: /proc/PID/root + mesh cert 경로 탐색
  │   ├─ Mode 3: Envoy admin API (nsenter → localhost:15000/certs)
  │   ├─ Mode 4: /proc/PID/cmdline 인자 파싱
  │   └─ Mode 5: /proc/PID/environ 환경변수 파싱
  ├─ JSON line 출력 (stdout)
  └─ (선택) HTTP POST → Correlator (-correlator-url 지정 시)
```

## 캡처 필드

| 필드 | eBPF 소스 | 설명 |
|------|-----------|------|
| client_random[32] | SSL struct + configurable offset | TLS handshake CSPRNG (세션 유일 키) |
| server_random[32] | SSL struct + configurable offset | TLS handshake CSPRNG (세션 유일 키) |
| role | ssl->server field | client(0) / server(1) |
| PID, TID | bpf_get_current_pid_tgid() | 프로세스 식별 |
| comm[16] | bpf_get_current_comm() | 프로세스 이름 |
| local_cert_ptr | SSL → cert → key → x509 (OpenSSL only) | X509* 포인터 |
| peer_cert_ptr | SSL → session → peer (OpenSSL only) | X509* 포인터 |
| cross_node_hop_token | FNV-1a(client_random) | eStitch 호환 |

## SSL Struct Offset 전략

TLS 라이브러리 내부 구조체의 필드 offset은 바이너리 디스어셈블리로 결정했다.

### OpenSSL 3.0.13 (Ubuntu 24.04)

`SSL_get_client_random`, `SSL_get_server_random`, `SSL_is_server` 등의 디스어셈블리에서 추출:

| 필드 | 오프셋 | 결정 방법 |
|------|--------|-----------|
| server_random[32] | SSL + 0x140 | `SSL_get_server_random: lea 0x140(%rdi),%rsi` |
| client_random[32] | SSL + 0x160 | `SSL_get_client_random: lea 0x160(%rdi),%rsi` |
| server flag (int) | SSL + 0x38 | `SSL_is_server: mov 0x38(%rdi),%eax` |
| cert (CERT*) | SSL + 0x898 | `SSL_get_certificate: mov 0x898(%rdi),%rax` → double deref |
| session (SSL_SESSION*) | SSL + 0x918 | `SSL_get0_peer_certificate: mov 0x918(%rdi),%rax` |
| session→peer | +0x2b8 | `mov 0x2b8(%rax),%rax` |

### BoringSSL (Envoy/Istio 1.29)

Envoy 바이너리(`/proc/PID/root/usr/local/bin/envoy`) 디스어셈블리에서 추출:

| 필드 | 오프셋 | 결정 방법 |
|------|--------|-----------|
| s3 pointer | SSL + 0x30 | `ssl_write_client_hello: CBB_add_bytes(cbb, ssl->s3+0x30, 32)` |
| server_random[32] | s3 + 0x10 | `tls13_server_handshake: lea 0x10(%r14),%rdi; RAND_bytes(rdi, 0x20)` |
| client_random[32] | s3 + 0x30 | `ssl_write_client_hello: CBB_add_bytes(cbb, ssl->s3+0x30, 32)` |
| server flag (bit0) | SSL + 0xa4 | `SSL_is_server: movzbl 0xa4(%rdi),%eax; and $0x1,%eax` |

주의: BoringSSL의 s3 struct에서 server_random(0x10)이 client_random(0x30) **앞에** 위치한다.

Offset은 `ssl_offsets_map` BPF map을 통해 런타임에 설정된다. `--boringssl` 플래그로 전환.

## SPIFFE Identity 추출 (CertResolver)

Istio SDS 환경에서 인증서는 파일이 아닌 **메모리**에 존재한다. CertResolver는 5가지 경로를 순차 탐색한다:

### Mode 1: 정적 cert 디렉토리 (테스트용)
`--cert-dir /path/to/certs` → `cert-chain.pem`, `cert.pem` 등에서 SPIFFE URI 추출.

### Mode 2: /proc/PID/root + mesh cert 경로
컨테이너 내 파일시스템에서 잘 알려진 경로 탐색:
- Istio: `/etc/certs/cert-chain.pem`, `/var/run/secrets/istio/tls/cert-chain.pem`
- SPIRE: `/run/spire/agent/public/svid.0.pem`
- Consul: `/etc/connect/tls/leaf-cert.pem`

### Mode 3: Envoy admin API (Istio SDS 환경)
Istio가 SDS로 인증서를 제공하면 파일이 없다. 대신:
1. `/proc/PID/comm`에서 `envoy` 또는 `wrk:worker` 확인
2. `/proc/PID/environ`에서 `INSTANCE_IP` (pod IP) 추출
3. `nsenter -t PID -n -- curl localhost:15000/certs` 로 admin API 접근
4. JSON 응답에서 `cert_chain[].subject_alt_names[].uri` 파싱

### Mode 4: /proc/PID/cmdline 인자 파싱
`--cert=`, `--tls-cert-file=` 등의 커맨드라인 인자에서 cert 경로 추출.

### Mode 5: /proc/PID/environ 환경변수
`CERT`, `CLIENT_CERT`, `SSL_CERT_FILE` 등의 환경변수에서 cert 경로 추출.

## 개발 과정에서 겪은 문제와 해결

### 1. OpenSSL struct offset 결정
- **문제**: OpenSSL 3.x는 내부 구조체가 opaque. DWARF 디버그 정보도 없음.
- **해결**: `objdump -d`로 `SSL_get_client_random`, `SSL_get_server_random` 디스어셈블리 → `lea 0x160(%rdi),%rsi` 패턴에서 offset 확인.
- **추가 시도**: X509 struct 내 DER 버퍼 offset 탐색 → segfault로 실패 → 파일/API 기반 cert 추출로 전환.

### 2. BoringSSL role 판별
- **문제**: 첫 구현에서 `role=unknown`만 출력. OpenSSL의 `ssl->server` offset(0x38)이 BoringSSL에서는 다른 필드.
- **해결**: BoringSSL `SSL_is_server` 디스어셈블리 → `movzbl 0xa4(%rdi),%eax; and $0x1,%eax` → ssl+0xa4의 bit 0이 server flag.

### 3. Envoy comm 이름
- **문제**: Envoy 프로세스의 `/proc/PID/comm`이 `envoy`가 아닌 `wrk:worker_0` 등.
- **해결**: certresolver에서 `wrk:worker` prefix도 Envoy로 인식하도록 수정.

### 4. Envoy admin API 접근
- **문제**: Envoy admin port(15000)가 localhost에만 바인딩 → agent(호스트)에서 직접 접근 불가.
- **해결**: `nsenter -t PID -n` 으로 pod의 network namespace에 진입 → `curl localhost:15000/certs` → SPIFFE URI 추출.

### 5. Connection pooling으로 이벤트 0개
- **문제**: 기존 TLS 세션 재사용 → 새 handshake 없음 → 캡처 0개.
- **해결**: Pod 재시작으로 기존 연결 초기화 → 새 handshake 강제 발생.

### 6. openssl CLI 미캡처
- **문제**: `openssl s_client`가 `SSL_connect` → `SSL_do_handshake` tail call → uretprobe 미작동.
- **결론**: 실제 워크로드(Python ssl, curl, Envoy)는 정상 동작. openssl CLI는 테스트 도구 한정 문제.

### 7. Agent 로그로 디스크 100% 사용
- **문제**: `--log-level debug`로 3개 agent 프로세스 실행 → 각각 14~17GB 로그 → 디스크 100%.
- **해결**: 좀비 프로세스 수동 kill (`sudo kill -9`). info 레벨 사용 권장.

## 지원 범위

| TLS 라이브러리 | 지원 | 비고 |
|---------------|------|------|
| OpenSSL 3.x | **검증됨** | Ubuntu 24.04 libssl.so.3, Python/curl mTLS 테스트 통과 |
| BoringSSL (Envoy) | **검증됨** | Istio 1.29 Envoy sidecar, role + SPIFFE 캡처 성공 |
| OpenSSL 1.1.x | 미검증 | offset이 다름, ssl_offsets_map으로 설정 가능 |
| Rustls | 미지원 | C ABI 없어 uprobe 불가 |

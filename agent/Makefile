CLANG    ?= clang
CFLAGS    = -O3 -g -Wall -target bpf -D__TARGET_ARCH_x86

BPF_SRC   = bpf/tls_audit.bpf.c
BPF_HDR   = bpf/tls_audit.bpf.h
BPF_OBJ   = bpf/tls_audit.bpf.o
COMMON_H  = ../common/bpf/common_types.bpf.h
VMLINUX   = ../common/bpf/vmlinux.h

.PHONY: all generate build clean vmlinux

all: generate build

$(VMLINUX):
	bpftool btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null | grep -v '^skipping' > $(VMLINUX)

$(BPF_OBJ): $(BPF_SRC) $(BPF_HDR) $(COMMON_H) $(VMLINUX)
	$(CLANG) $(CFLAGS) -I../common/bpf -Ibpf -c $(BPF_SRC) -o $(BPF_OBJ)

generate: $(VMLINUX) $(BPF_OBJ)
	GOPACKAGE=main go run github.com/cilium/ebpf/cmd/bpf2go \
		-target amd64 \
		-type ev_hdr \
		-type tls_handshake_event \
		-type ssl_offsets \
		tlsAudit $(BPF_SRC) -- \
		$(CFLAGS) -Ibpf -I../common/bpf

build:
	go build -o tls-audit-agent .

clean:
	rm -f $(BPF_OBJ) $(VMLINUX) tls-audit-agent *_bpfel.go *_bpfel.o

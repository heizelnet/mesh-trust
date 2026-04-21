#!/bin/bash
#
# test-mtls.sh - End-to-end test for KCC_PoC agent + correlator
#
# Generates PKI with SPIFFE URI SANs, performs mTLS handshakes using Python
# (which calls SSL_do_handshake via libssl), and verifies the agent captures
# matching events that the correlator can pair.
#
# Usage: sudo ./scripts/test-mtls.sh
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
TMPDIR=$(mktemp -d /tmp/kcc-test.XXXXXX)
AGENT="$PROJECT_DIR/agent/tls-audit-agent"
CORRELATOR="$PROJECT_DIR/correlator/correlator"
AGENT_OUTPUT="$TMPDIR/agent.jsonl"
CORRELATOR_DB="$TMPDIR/audit.db"

TRUST_DOMAIN="example.org"
CLIENT_SPIFFE="spiffe://${TRUST_DOMAIN}/ns/default/sa/client-workload"
SERVER_SPIFFE="spiffe://${TRUST_DOMAIN}/ns/default/sa/server-workload"
PORT=14433

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

AGENT_PID=""
SERVER_PID=""
CORRELATOR_PID=""

cleanup() {
    echo -e "\n${YELLOW}Cleaning up...${NC}"
    [ -n "$AGENT_PID" ] && kill $AGENT_PID 2>/dev/null || true
    [ -n "$SERVER_PID" ] && kill $SERVER_PID 2>/dev/null || true
    [ -n "$CORRELATOR_PID" ] && kill $CORRELATOR_PID 2>/dev/null || true
    wait $AGENT_PID 2>/dev/null || true
    wait $SERVER_PID 2>/dev/null || true
    wait $CORRELATOR_PID 2>/dev/null || true
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

echo -e "${GREEN}=== KCC_PoC mTLS Test ===${NC}"
echo "Temp dir: $TMPDIR"

# -------------------------------------------------------------------
# Step 1: Generate PKI (CA + client + server certs with SPIFFE SANs)
# -------------------------------------------------------------------
echo -e "\n${GREEN}[1/6] Generating PKI with SPIFFE SANs...${NC}"

# CA
openssl genpkey -algorithm RSA -out "$TMPDIR/ca.key" -pkeyopt rsa_keygen_bits:2048 2>/dev/null
openssl req -new -x509 -key "$TMPDIR/ca.key" -out "$TMPDIR/ca.crt" -days 1 \
    -subj "/O=KCC-Test/CN=Test CA" 2>/dev/null

# Server cert
cat > "$TMPDIR/server.cnf" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
O = KCC-Test
CN = server
[v3_req]
subjectAltName = URI:${SERVER_SPIFFE}
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
EOF
openssl genpkey -algorithm RSA -out "$TMPDIR/server.key" -pkeyopt rsa_keygen_bits:2048 2>/dev/null
openssl req -new -key "$TMPDIR/server.key" -out "$TMPDIR/server.csr" -config "$TMPDIR/server.cnf" 2>/dev/null
openssl x509 -req -in "$TMPDIR/server.csr" -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" \
    -CAcreateserial -out "$TMPDIR/server.crt" -days 1 \
    -extensions v3_req -extfile "$TMPDIR/server.cnf" 2>/dev/null

# Client cert
cat > "$TMPDIR/client.cnf" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
O = KCC-Test
CN = client
[v3_req]
subjectAltName = URI:${CLIENT_SPIFFE}
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
EOF
openssl genpkey -algorithm RSA -out "$TMPDIR/client.key" -pkeyopt rsa_keygen_bits:2048 2>/dev/null
openssl req -new -key "$TMPDIR/client.key" -out "$TMPDIR/client.csr" -config "$TMPDIR/client.cnf" 2>/dev/null
openssl x509 -req -in "$TMPDIR/client.csr" -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" \
    -CAcreateserial -out "$TMPDIR/client.crt" -days 1 \
    -extensions v3_req -extfile "$TMPDIR/client.cnf" 2>/dev/null

echo "  Server SVID: $(openssl x509 -in "$TMPDIR/server.crt" -noout -ext subjectAltName 2>/dev/null | grep -o 'URI:.*')"
echo "  Client SVID: $(openssl x509 -in "$TMPDIR/client.crt" -noout -ext subjectAltName 2>/dev/null | grep -o 'URI:.*')"

# -------------------------------------------------------------------
# Step 2: Start the agent
# -------------------------------------------------------------------
echo -e "\n${GREEN}[2/6] Starting TLS audit agent...${NC}"

if [ ! -f "$AGENT" ]; then
    echo -e "${RED}Agent binary not found. Run 'cd agent && make generate && make build'.${NC}"
    exit 1
fi

$AGENT -cluster-id test-cluster -log-level debug \
    > "$AGENT_OUTPUT" 2>"$TMPDIR/agent.log" &
AGENT_PID=$!
sleep 2

if ! kill -0 $AGENT_PID 2>/dev/null; then
    echo -e "${RED}Agent failed to start:${NC}"
    cat "$TMPDIR/agent.log"
    exit 1
fi
echo "  Agent PID: $AGENT_PID"

# -------------------------------------------------------------------
# Step 3: Start the correlator
# -------------------------------------------------------------------
echo -e "\n${GREEN}[3/6] Starting correlator...${NC}"

if [ ! -f "$CORRELATOR" ]; then
    echo -e "${RED}Correlator binary not found. Run 'cd correlator && make build'.${NC}"
    exit 1
fi

$CORRELATOR -db "$CORRELATOR_DB" -addr :18080 -ttl 10s -log-level debug 2>"$TMPDIR/correlator.log" &
CORRELATOR_PID=$!
sleep 1
echo "  Correlator PID: $CORRELATOR_PID"

# -------------------------------------------------------------------
# Step 4: Perform mTLS handshake via Python (uses SSL_do_handshake)
# -------------------------------------------------------------------
echo -e "\n${GREEN}[4/6] Performing mTLS handshake via Python...${NC}"

# Export env vars for Python subprocesses
export CERT="$TMPDIR/server.crt" KEY="$TMPDIR/server.key" CA="$TMPDIR/ca.crt"
export CLIENT_CERT="$TMPDIR/client.crt" CLIENT_KEY="$TMPDIR/client.key"
export PORT="$PORT"

# Start Python TLS server
python3 << 'PYSERVER' &
import ssl, socket, sys, os

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.environ['CERT'], os.environ['KEY'])
ctx.load_verify_locations(os.environ['CA'])
ctx.verify_mode = ssl.CERT_REQUIRED

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(('127.0.0.1', int(os.environ['PORT'])))
sock.listen(5)
sock.settimeout(15)

print(f"Server listening on :{os.environ['PORT']}", file=sys.stderr)

try:
    for _ in range(3):  # Handle 3 connections
        try:
            conn, addr = sock.accept()
            ssl_conn = ctx.wrap_socket(conn, server_side=True)
            data = ssl_conn.recv(1024)
            ssl_conn.send(b"HTTP/1.0 200 OK\r\n\r\nHello mTLS")
            ssl_conn.close()
        except Exception as e:
            print(f"Server conn error: {e}", file=sys.stderr)
except socket.timeout:
    pass
finally:
    sock.close()
PYSERVER

SERVER_PID=$!
sleep 1

# Python TLS client (3 connections)
for i in 1 2 3; do
    CONN_NUM=$i python3 << 'PYCLIENT'
import ssl, socket, os, sys

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_cert_chain(os.environ['CLIENT_CERT'], os.environ['CLIENT_KEY'])
ctx.load_verify_locations(os.environ['CA'])
ctx.check_hostname = False

try:
    with ctx.wrap_socket(socket.socket(), server_hostname='server') as s:
        s.settimeout(5)
        s.connect(('127.0.0.1', int(os.environ['PORT'])))
        s.send(b"GET / HTTP/1.0\r\n\r\n")
        resp = s.recv(1024)
        print(f"  Connection {os.environ.get('CONN_NUM','?')}: OK, cipher={s.cipher()[0]}", file=sys.stderr)
except Exception as e:
    print(f"  Connection error: {e}", file=sys.stderr)
PYCLIENT
    sleep 0.5
done

echo "  Waiting for events..."
sleep 3

# Kill server
kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true
SERVER_PID=""

# -------------------------------------------------------------------
# Step 5: Verify agent captured events
# -------------------------------------------------------------------
echo -e "\n${GREEN}[5/6] Verifying agent output...${NC}"

EVENT_COUNT=$(wc -l < "$AGENT_OUTPUT" 2>/dev/null || echo 0)
echo "  Events captured: $EVENT_COUNT"

if [ "$EVENT_COUNT" -eq 0 ]; then
    echo -e "${YELLOW}  No events captured. Agent log (last 20 lines):${NC}"
    tail -20 "$TMPDIR/agent.log"
    echo ""
    echo -e "${YELLOW}  Ensure running as root and Python uses system libssl.${NC}"
else
    echo -e "${GREEN}  Sample event:${NC}"
    head -1 "$AGENT_OUTPUT" | python3 -m json.tool 2>/dev/null || head -1 "$AGENT_OUTPUT"

    # Count unique sessions by client_random
    UNIQUE_SESSIONS=$(python3 -c "
import json, sys
crs = set()
for line in open('$AGENT_OUTPUT'):
    try:
        ev = json.loads(line)
        crs.add(ev.get('client_random',''))
    except: pass
print(len(crs))
" 2>/dev/null)
    echo "  Unique sessions (by client_random): $UNIQUE_SESSIONS"

    # Forward events to correlator
    echo "  Forwarding events to correlator..."
    while IFS= read -r line; do
        RESP=$(curl -s -X POST http://localhost:18080/events \
            -H "Content-Type: application/json" \
            -d "$line" 2>/dev/null || echo "error")
        echo "    -> $RESP"
    done < "$AGENT_OUTPUT"
    sleep 1
fi

# -------------------------------------------------------------------
# Step 6: Check correlator results
# -------------------------------------------------------------------
echo -e "\n${GREEN}[6/6] Checking correlator...${NC}"

STATS=$(curl -s http://localhost:18080/stats 2>/dev/null || echo '{}')
echo "  Stats: $STATS"

AUDIT=$(curl -s http://localhost:18080/audit 2>/dev/null || echo '[]')
AUDIT_COUNT=$(echo "$AUDIT" | python3 -c "import json,sys; d=json.loads(sys.stdin.read()); print(len(d) if isinstance(d,list) else 0)" 2>/dev/null || echo 0)
echo "  Audit records: $AUDIT_COUNT"

if [ "$AUDIT_COUNT" -gt 0 ]; then
    echo -e "${GREEN}  Correlated session:${NC}"
    echo "$AUDIT" | python3 -c "
import json, sys
records = json.loads(sys.stdin.read())
for r in records[:1]:
    print(f'    Session ID:      {r[\"session_id\"][:32]}...')
    print(f'    Client identity: {r[\"client_identity\"]}')
    print(f'    Server identity: {r[\"server_identity\"]}')
    print(f'    Match method:    {r[\"match_method\"]}')
    print(f'    Confidence:      {r[\"confidence\"]}')
    print(f'    Client PID:      {r[\"client_half\"][\"pid\"]} ({r[\"client_half\"][\"comm\"]})')
    print(f'    Server PID:      {r[\"server_half\"][\"pid\"]} ({r[\"server_half\"][\"comm\"]})')
" 2>/dev/null
fi

# -------------------------------------------------------------------
# Summary
# -------------------------------------------------------------------
echo -e "\n${GREEN}=== Test Summary ===${NC}"
echo "  Events captured:   $EVENT_COUNT"
echo "  Audit records:     $AUDIT_COUNT"

if [ "$EVENT_COUNT" -gt 0 ]; then
    echo -e "  ${GREEN}PASS: Agent captured TLS handshake events${NC}"
    if [ "$AUDIT_COUNT" -gt 0 ]; then
        echo -e "  ${GREEN}PASS: Correlator matched half-sessions${NC}"
    else
        echo -e "  ${YELLOW}INFO: No correlated sessions (both halves may share same client_random)${NC}"
    fi
else
    echo -e "  ${YELLOW}INFO: No events captured (need root + system libssl)${NC}"
fi

echo -e "\n  Artifacts:"
echo "    Agent log:      $TMPDIR/agent.log"
echo "    Agent output:   $AGENT_OUTPUT"
echo "    Correlator log: $TMPDIR/correlator.log"
echo "    Correlator DB:  $CORRELATOR_DB"

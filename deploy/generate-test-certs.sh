#!/usr/bin/env bash
# Generate a development CA, a server certificate and a client certificate for
# local mTLS testing.
#
# These are self-signed development credentials. A real deployment obtains its
# client TOTP key and credentials through NVLAP accreditation, as described in
# the NIST credentials specification.
#
# Usage: deploy/generate-test-certs.sh [output-dir]   (default: deploy/certs)

set -euo pipefail

OUT_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/certs}"
DAYS=3650

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

echo "==> Certificate authority"
openssl req -x509 -newkey rsa:3072 -sha256 -days "$DAYS" -nodes \
    -keyout ca.key -out ca.crt \
    -subj "/C=TW/O=NCCU ACVP Development/CN=NCCU ACVP Development Root"

echo "==> Server certificate"
openssl req -newkey rsa:3072 -sha256 -nodes \
    -keyout server.key -out server.csr \
    -subj "/C=TW/O=NCCU ACVP Development/CN=localhost"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days "$DAYS" -sha256 \
    -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")

echo "==> Client certificate"
openssl req -newkey rsa:3072 -sha256 -nodes \
    -keyout client.key -out client.csr \
    -subj "/C=TW/O=NCCU ACVP Development/OU=ACVP Client/CN=acvp-development-client"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days "$DAYS" -sha256 \
    -extfile <(printf "extendedKeyUsage=clientAuth\n")

rm -f server.csr client.csr

echo
echo "Wrote to $OUT_DIR:"
echo "  ca.crt      -> nginx ssl_client_certificate"
echo "  server.crt  -> nginx ssl_certificate"
echo "  server.key  -> nginx ssl_certificate_key"
echo "  client.crt / client.key -> the ACVP client"
echo
echo "Client identity as the backend computes it (SHA-256 fingerprint):"
openssl x509 -in client.crt -noout -fingerprint -sha256 \
    | sed 's/.*=//; s/://g'
echo
echo "Try it with:"
echo "  curl --cacert $OUT_DIR/ca.crt --cert $OUT_DIR/client.crt --key $OUT_DIR/client.key \\"
echo "       https://localhost/acvp/v1/version"

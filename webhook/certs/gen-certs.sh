#!/usr/bin/env bash
# Generate self-signed TLS certificates for the ModelGuard webhook.
# Usage: ./gen-certs.sh [output-dir]
#
# The cert's CN and SAN are set to the in-cluster DNS name so the
# Kubernetes API server trusts the webhook when calling it.

set -euo pipefail

OUTDIR="${1:-.}"
SERVICE_NAME="modelguard-webhook"
NAMESPACE="modelguard"
FQDN="${SERVICE_NAME}.${NAMESPACE}.svc"
DAYS=365

mkdir -p "$OUTDIR"

# Create an OpenSSL config with SAN.
OPENSSL_CNF=$(mktemp)
trap 'rm -f "$OPENSSL_CNF"' EXIT

cat > "$OPENSSL_CNF" <<EOF
[req]
default_bits       = 2048
prompt             = no
distinguished_name = dn
req_extensions     = v3_req
x509_extensions    = v3_req

[dn]
CN = ${FQDN}

[v3_req]
basicConstraints     = CA:FALSE
keyUsage             = digitalSignature, keyEncipherment
extendedKeyUsage     = serverAuth
subjectAltName       = @alt_names

[alt_names]
DNS.1 = ${FQDN}
DNS.2 = ${SERVICE_NAME}.${NAMESPACE}.svc.cluster.local
DNS.3 = ${SERVICE_NAME}.${NAMESPACE}
DNS.4 = ${SERVICE_NAME}
EOF

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${OUTDIR}/tls.key" \
    -out "${OUTDIR}/tls.crt" \
    -days "$DAYS" \
    -config "$OPENSSL_CNF" \
    -sha256

echo "Certificates written to ${OUTDIR}/tls.crt and ${OUTDIR}/tls.key"
echo "  CN:  ${FQDN}"
echo "  SAN: ${FQDN}, ${SERVICE_NAME}.${NAMESPACE}.svc.cluster.local, ${SERVICE_NAME}.${NAMESPACE}, ${SERVICE_NAME}"
echo "  Valid for ${DAYS} days"

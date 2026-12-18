#!/usr/bin/env bash
# VitalPath Component 1 - PKI setup
# Builds the VitalPath Root CA and issues test device certificates
# covering every Certificate-factor scenario:
#   ECG-01   valid                      -> C = 1.0
#   SPO2-02  valid                      -> C = 1.0
#   BP-03    expired                    -> C = 0.0 (hard fail)
#   HR-04    revoked (on CRL)           -> C = 0.0 (hard fail)
#   RR-05    valid, expires in 10 days  -> C = 0.75 (renewal due)
#   ROGUE-99 unknown device, attacker CA -> rejected before scoring
#   ECG-01_forged  clone of ECG-01 signed by attacker CA -> C = 0.0
#
# Usage: bash pki/setup_ca.sh        (run from the project root)
# Re-running wipes and rebuilds everything under pki/out/.

# Stop on any error (-e), on use of an undefined variable (-u), and if any
# command in a pipeline fails (-o pipefail).
set -euo pipefail
# Move into the pki/ folder (where this script lives) so every relative
# path below works no matter where the script was started from.
cd "$(dirname "$0")"
OUT=out
# Start from a clean slate: delete any previous output.
rm -rf "$OUT"
# Folders: ca = root CA files, devices = genuine device certs,
# rogue = attacker files, db = OpenSSL's CA bookkeeping.
mkdir -p "$OUT"/{ca,devices,rogue,db}
# index.txt is OpenSSL's list of every certificate the CA has issued/revoked.
touch "$OUT/db/index.txt"
# Next serial number to give a certificate, and next CRL number (hex).
echo 1000 > "$OUT/db/serial"
echo 1000 > "$OUT/db/crlnumber"

# ---------- OpenSSL CA config ----------
# Write the config file that `openssl ca` reads. The quoted 'EOF' stops bash
# from expanding $dir, so OpenSSL sees it literally and expands it itself.
cat > "$OUT/openssl.cnf" <<'EOF'
# Which CA section to use by default.
[ ca ]
default_ca = vitalpath_ca

# Where the CA keeps its files and the defaults for issued certificates.
[ vitalpath_ca ]
dir             = ./out
database        = $dir/db/index.txt
serial          = $dir/db/serial
crlnumber       = $dir/db/crlnumber
new_certs_dir   = $dir/devices
certificate     = $dir/ca/root_ca.crt
private_key     = $dir/ca/root_ca.key
default_md      = sha256
default_days    = 365
default_crl_days= 30
policy          = device_policy
# Allow two certificates with the same name (needed when re-issuing).
unique_subject  = no
# Ignore extensions requested in the CSR; only use the ones defined here.
copy_extensions = none

# Rules for the subject of a device certificate request:
# CN must be given, O must equal the CA's O ("VitalPath"), OU is optional.
[ device_policy ]
commonName          = supplied
organizationName    = match
organizationalUnitName = optional

# Extensions put into every device certificate.
[ device_ext ]
# A device is not a CA, so it can never sign other certificates.
basicConstraints       = critical, CA:FALSE
# The key may sign data and take part in key exchange (TLS).
keyUsage               = critical, digitalSignature, keyAgreement
# The certificate may be used by a client to authenticate (checked in cert_factor.py).
extendedKeyUsage       = clientAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer

# Extensions for the root CA certificate itself.
[ ca_ext ]
# It is a CA, but may only sign end-device certs (no intermediate CAs).
basicConstraints       = critical, CA:TRUE, pathlen:0
# It may sign certificates and revocation lists.
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
EOF

CNF="$OUT/openssl.cnf"
ORG="VitalPath"

# Step 1: create the trusted root. Every genuine device cert is signed by this key.
echo "[1/4] Creating VitalPath Root CA (ECDSA P-256, 10 years)"
# Generate the CA's private key on the P-256 elliptic curve.
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/ca/root_ca.key"
# Create a self-signed CA certificate from that key, valid for 3650 days.
openssl req -new -x509 -key "$OUT/ca/root_ca.key" -sha256 -days 3650 \
  -subj "/CN=VitalPath Root CA/O=$ORG/OU=Ambulance Edge PKI" \
  -config "$CNF" -extensions ca_ext -out "$OUT/ca/root_ca.crt"

# Helper that creates one device: key -> certificate request (CSR) -> CA-signed cert.
# Any extra arguments (e.g. -days 10) are passed straight to `openssl ca`.
issue() {  # issue <device_id> <extra ca args...>
  local id="$1"; shift
  # 1) the device's own private key
  openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/devices/$id.key"
  # 2) a CSR whose Common Name (CN) is the device ID
  openssl req -new -key "$OUT/devices/$id.key" \
    -subj "/CN=$id/O=$ORG/OU=IoMT Device" -out "$OUT/devices/$id.csr"
  # 3) the root CA signs the CSR, producing the device certificate
  openssl ca -batch -config "$CNF" -extensions device_ext \
    -in "$OUT/devices/$id.csr" -out "$OUT/devices/$id.crt" "$@" 2>/dev/null
  echo "      issued $id"
}

# Step 2: issue the genuine device certificates.
echo "[2/4] Issuing device certificates"
issue ECG-01
issue SPO2-02
# BP-03 gets fixed dates in the past so it is already expired.
issue BP-03  -startdate 20250101000000Z -enddate 20250601000000Z   # expired
issue HR-04
# RR-05 is valid but only for 10 days, so it falls inside the 30-day renewal window.
issue RR-05  -days 10                                              # near expiry

# Step 3: revoke HR-04 (pretend its key was stolen) and publish the
# Certificate Revocation List (CRL) that lists it as revoked.
echo "[3/4] Revoking HR-04 and publishing CRL"
# Mark HR-04 as revoked in the CA database (index.txt).
openssl ca -batch -config "$CNF" -revoke "$OUT/devices/HR-04.crt" \
  -crl_reason keyCompromise 2>/dev/null
# Generate the CA-signed CRL file that the validator loads.
openssl ca -batch -config "$CNF" -gencrl -out "$OUT/ca/root_ca.crl" 2>/dev/null

# Step 4: simulate an attacker who builds their own CA. It even copies the
# real CA's name, but it uses a different key, so its signatures won't verify.
echo "[4/4] Simulating attacker: rogue CA + cloned identity ROGUE-99"
# Attacker's CA key and self-signed CA cert.
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/rogue/rogue_ca.key"
openssl req -new -x509 -key "$OUT/rogue/rogue_ca.key" -days 365 \
  -subj "/CN=VitalPath Root CA/O=$ORG" -out "$OUT/rogue/rogue_ca.crt"
# ROGUE-99: a device that was never registered, signed by the rogue CA.
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/rogue/ROGUE-99.key"
openssl req -new -key "$OUT/rogue/ROGUE-99.key" \
  -subj "/CN=ROGUE-99/O=$ORG" -out "$OUT/rogue/ROGUE-99.csr"
# `openssl x509 -req` signs a CSR directly with a CA key (no CA database needed).
openssl x509 -req -in "$OUT/rogue/ROGUE-99.csr" -CA "$OUT/rogue/rogue_ca.crt" \
  -CAkey "$OUT/rogue/rogue_ca.key" -CAcreateserial -days 365 -sha256 \
  -out "$OUT/rogue/ROGUE-99.crt" 2>/dev/null
# Cloned identity: attacker forges a cert claiming to be the real ECG-01
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/rogue/ECG-01_forged.key"
openssl req -new -key "$OUT/rogue/ECG-01_forged.key" \
  -subj "/CN=ECG-01/O=$ORG/OU=IoMT Device" -out "$OUT/rogue/ECG-01_forged.csr"
openssl x509 -req -in "$OUT/rogue/ECG-01_forged.csr" -CA "$OUT/rogue/rogue_ca.crt" \
  -CAkey "$OUT/rogue/rogue_ca.key" -CAcreateserial -days 365 -sha256 \
  -out "$OUT/rogue/ECG-01_forged.crt" 2>/dev/null

# Delete the temporary CSRs and the extra <serial>.pem copies `openssl ca` leaves behind.
rm -f "$OUT"/devices/*.csr "$OUT"/rogue/*.csr "$OUT"/devices/*.pem
echo
# Sanity check: let OpenSSL itself verify each cert against the real CA and CRL.
# Expected: valid certs print "OK", the others print an error number.
echo "Done. Quick OpenSSL check of each certificate against the real CA:"
for c in "$OUT"/devices/*.crt "$OUT"/rogue/ROGUE-99.crt "$OUT"/rogue/ECG-01_forged.crt; do
  printf "  %-10s " "$(basename "$c" .crt)"
  # -crl_check makes OpenSSL also look the cert up in the CRL (catches HR-04).
  # `|| true` keeps the script going even though some certs fail verification.
  openssl verify -CAfile "$OUT/ca/root_ca.crt" -CRLfile "$OUT/ca/root_ca.crl" \
    -crl_check "$c" 2>&1 | grep -E "OK|error [0-9]+" | head -1 || true
done

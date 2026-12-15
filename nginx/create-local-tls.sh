#!/bin/sh
# Issue separate certificates for the browser and the internal HTTPS upstream.
set -eu
umask 077

base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
destination="$base/tls"
if [ -e "$destination" ] || [ -L "$destination" ]; then
    echo "Каталог nginx/tls уже существует. Проверьте текущие сертификаты перед заменой." >&2
    exit 1
fi

work=$(mktemp -d "$base/.tls.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/public"

openssl req -x509 -newkey rsa:3072 -nodes -days 365 -sha256 \
    -subj '/CN=WebVulnDetector local CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$work/ca.key" -out "$work/public/ca.pem"

issue() {
    name="$1"
    san="$2"
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name" \
        -keyout "$work/public/$name.key" -out "$work/$name.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' \
        "$san" > "$work/$name.ext"
    openssl x509 -req -days 90 -sha256 -in "$work/$name.csr" \
        -CA "$work/public/ca.pem" -CAkey "$work/ca.key" -CAserial "$work/ca.srl" -CAcreateserial \
        -extfile "$work/$name.ext" -out "$work/public/$name.pem"
}

issue localhost 'DNS:localhost,IP:127.0.0.1'
issue backend 'DNS:backend'
issue postgres 'DNS:postgres'
openssl verify -CAfile "$work/public/ca.pem" -verify_hostname localhost "$work/public/localhost.pem"
openssl verify -CAfile "$work/public/ca.pem" -verify_hostname backend "$work/public/backend.pem"
openssl verify -CAfile "$work/public/ca.pem" -verify_hostname postgres "$work/public/postgres.pem"
mv "$work/public" "$destination"

#!/usr/bin/env bash
# PostgreSQL connection settings are supplied through PGHOST, PGPORT, PGUSER and PGPASSFILE.
set -euo pipefail
umask 077

openssl_bin=${OPENSSL_BIN:-openssl}
case $("$openssl_bin" version) in
  "OpenSSL 3."*) ;;
  *) printf '%s\n' 'OpenSSL 3 is required for AES-GCM CMS.' >&2; exit 2 ;;
esac
usage() {
    printf '%s\n' 'Usage:' \
        '  encrypted-backup.sh create DATABASE RECIPIENT_CERT ARCHIVE' \
        '  encrypted-backup.sh restore NEW_DATABASE RECIPIENT_CERT PRIVATE_KEY ARCHIVE' >&2
    exit 2
}

scratch=
trap 'if [[ -n "$scratch" ]]; then rm -rf -- "$scratch"; fi' EXIT
trap 'exit 1' HUP INT TERM
case ${1:-} in
  create)
    [[ $# == 4 ]] || usage
    database=$2
    recipient=$3
    archive=$4
    scratch=$(mktemp -d "$(dirname -- "$archive")/.wvd-backup.XXXXXXXX")
    pg_dump --no-password --format=custom --exclude-table-data=public.user_sessions --dbname="$database" |
        "$openssl_bin" cms -encrypt -binary -stream -aes-256-gcm -outform DER \
            -recip "$recipient" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 \
            -out "$scratch/archive.cms"
    # Publishing via a hard link is atomic and refuses to replace an existing backup.
    python3 -c 'import os, sys; os.link(sys.argv[1], sys.argv[2])' "$scratch/archive.cms" "$archive"
    ;;
  restore)
    [[ $# == 5 && $2 =~ ^[a-z][a-z0-9_]{0,62}$ ]] || usage
    database=$2
    recipient=$3
    key=$4
    archive=$5
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/wvd-restore.XXXXXXXX")
    # Authenticate the whole envelope before connecting to the restore target.
    "$openssl_bin" cms -decrypt -binary -inform DER -in "$archive" -recip "$recipient" \
        -inkey "$key" -out "$scratch/archive.dump"
    pg_restore --list "$scratch/archive.dump" >/dev/null
    # createdb refuses an existing target. pg_restore never drops objects in an existing database.
    createdb --no-password -- "$database"
    pg_restore --no-password --exit-on-error --single-transaction --no-owner --no-acl \
        --dbname="$database" "$scratch/archive.dump"
    ;;
  *) usage ;;
esac

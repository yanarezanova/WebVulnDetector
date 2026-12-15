#!/bin/sh
set -eu

install -d -m 0700 -o postgres -g postgres /run/webvuln-db
install -m 0600 -o postgres -g postgres /etc/webvuln/postgres.key /run/webvuln-db/postgres.key
exec /usr/local/bin/docker-entrypoint.sh postgres "$@"

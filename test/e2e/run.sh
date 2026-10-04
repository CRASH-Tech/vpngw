#!/bin/sh
# Runs the end-to-end scenarios against the dev deployment (deploy/dev).
# Requires: Docker, sudo (for the tunlat namespace), Python 3 with
# requests and playwright (chromium) — E2E_PYTHON points to that interpreter.
set -e
cd "$(dirname "$0")/../.."
sudo ./test/e2e/tunlat.sh up
docker build -q -t vpngw-testclient test/e2e/client >/dev/null
docker compose -f deploy/dev/docker-compose.yml up -d --force-recreate
until docker exec vpngw vpngw healthcheck >/dev/null 2>&1; do sleep 2; done
sleep 5
[ -f test/e2e/e2e.env ] && . ./test/e2e/e2e.env
export E2E_IDP_PASS E2E_ADMIN_PASS E2E_SECRETS
exec "${E2E_PYTHON:-python3}" test/e2e/e2e.py

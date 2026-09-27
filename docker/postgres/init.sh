#!/bin/sh
# Runs once on first container start. Creates the least-privilege app role, then the schema.
set -e
psql -v ON_ERROR_STOP=1 -v app_pw="$AAI_APP_DB_PASSWORD" -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /docker/init.sql

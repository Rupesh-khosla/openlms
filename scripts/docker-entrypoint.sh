#!/bin/sh
# Run schema migrations before starting the application. Set
# OPENLMS_SKIP_MIGRATIONS=1 to manage migrations out-of-band.
set -e

if [ "${OPENLMS_SKIP_MIGRATIONS:-0}" != "1" ]; then
    echo "openlms: applying database migrations"
    alembic upgrade head
fi

exec "$@"

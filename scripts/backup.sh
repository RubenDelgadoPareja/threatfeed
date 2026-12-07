#!/usr/bin/env bash
# Daily backup of the ThreatFeed database.
#
# The dump is complete on purpose: listing_events is only restorable together
# with the indicators it references, because indicator ids are uuidv7 values
# generated at insert time — a re-ingested store never reproduces them, so a
# two-table dump would be unrestorable. Measured on a 475 MB store: ~38 MB
# gzipped, ~14 seconds, so retention costs about a gigabyte per month.
#
# Usage:   ./scripts/backup.sh            (cron it on the host)
# Env:     BACKUP_DIR (default ./backups), BACKUP_KEEP_DAYS (default 30)
set -euo pipefail

cd "$(dirname "$0")/.."
DEST="${BACKUP_DIR:-backups}"
KEEP_DAYS="${BACKUP_KEEP_DAYS:-30}"
STAMP="$(date -u +%Y-%m-%d)"
OUT="$DEST/threatfeed-$STAMP.sql.gz"

mkdir -p "$DEST"

# The credentials live inside the db container; pg_dump reads them from its own
# environment, so nothing secret passes through this script or a shell history.
if ! docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' \
    | gzip > "$OUT.part"; then
    rm -f "$OUT.part"
    echo "backup failed: pg_dump exited non-zero" >&2
    exit 1
fi

gzip -t "$OUT.part" && mv "$OUT.part" "$OUT"
echo "backup written: $OUT ($(du -h "$OUT" | cut -f1))"

find "$DEST" -name 'threatfeed-*.sql.gz' -mtime +"$KEEP_DAYS" -delete
echo "retention: $KEEP_DAYS days, $(ls "$DEST" | wc -l) backup(s) on disk"

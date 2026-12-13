"""Backfill source-specific result records in existing PostgreSQL databases."""

from sqlalchemy import text


def migrate_scanner_reports(connection) -> None:
    connection.execute(text("""
        DO $$ BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'ck_scanner_report_source'
                  AND conrelid = 'scanner_reports'::regclass
                  AND position('semgrep' in pg_get_constraintdef(oid)) > 0
            ) THEN
                ALTER TABLE scanner_reports DROP CONSTRAINT IF EXISTS ck_scanner_report_source;
                ALTER TABLE scanner_reports ADD CONSTRAINT ck_scanner_report_source
                    CHECK (scanner IN ('bandit', 'semgrep', 'zap', 'openvas'));
            END IF;
        END $$;
    """))
    connection.execute(text("""
        ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS scanner_report_id VARCHAR
    """))
    connection.execute(text("""
        DO $$ BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conname = 'fk_vulnerabilities_scanner_report'
                  AND conrelid = 'vulnerabilities'::regclass
            ) THEN
                ALTER TABLE vulnerabilities
                ADD CONSTRAINT fk_vulnerabilities_scanner_report
                FOREIGN KEY (scanner_report_id, scan_id) REFERENCES scanner_reports (id, scan_id);
            END IF;
        END $$;
    """))
    connection.execute(text("""
        CREATE INDEX IF NOT EXISTS ix_vulnerabilities_scanner_report_id
        ON vulnerabilities (scanner_report_id)
    """))
    connection.execute(text("""
        WITH legacy AS (
            SELECT id, scan_id, created_at,
                   CASE
                     WHEN imported_from = 'openvas_report' THEN 'openvas'
                     WHEN imported_from = 'zap_report' THEN 'zap-file'
                     WHEN source = 'DAST' THEN 'zap'
                     WHEN source = 'SAST' THEN 'bandit'
                   END AS batch
            FROM vulnerabilities
            WHERE scanner_report_id IS NULL
        ), batches AS (
            INSERT INTO scanner_reports (id, scan_id, scanner, origin, received_count, created_at)
            SELECT 'legacy:' || scan_id || ':' || batch, scan_id,
                   CASE WHEN batch = 'zap-file' THEN 'zap' ELSE batch END,
                   'legacy', COUNT(*), COALESCE(MIN(created_at), CURRENT_TIMESTAMP)
            FROM legacy WHERE batch IS NOT NULL GROUP BY scan_id, batch
            ON CONFLICT (id) DO UPDATE
            SET received_count = scanner_reports.received_count + EXCLUDED.received_count
            RETURNING id
        )
        UPDATE vulnerabilities AS finding
        SET scanner_report_id = batches.id
        FROM legacy JOIN batches ON batches.id = 'legacy:' || legacy.scan_id || ':' || legacy.batch
        WHERE finding.id = legacy.id
    """))
    connection.execute(text("""
        INSERT INTO bandit_finding_details (finding_id, file_path, line_number, confidence_score)
        SELECT v.id, v.affected_file, v.line_number, v.confidence_score
        FROM vulnerabilities v JOIN scanner_reports r ON r.id = v.scanner_report_id
        WHERE r.origin = 'legacy' AND r.scanner = 'bandit'
        ON CONFLICT (finding_id) DO NOTHING
    """))
    connection.execute(text("""
        INSERT INTO zap_finding_details (finding_id, resource_url, alert_ref)
        SELECT v.id, v.affected_file, v.scanner_rule_id
        FROM vulnerabilities v JOIN scanner_reports r ON r.id = v.scanner_report_id
        WHERE r.origin = 'legacy' AND r.scanner = 'zap'
        ON CONFLICT (finding_id) DO NOTHING
    """))
    connection.execute(text("""
        INSERT INTO openvas_finding_details (finding_id, host, service, port, protocol, severity_score)
        SELECT id, LEFT(host, 255), LEFT(service, 100),
               CASE WHEN split_part(service, '/', 1) ~ '^[0-9]{1,5}$'
                    THEN split_part(service, '/', 1)::integer END,
               NULLIF(LEFT(split_part(service, '/', 2), 20), ''), scanner_severity_score
        FROM (
            SELECT v.id, v.scanner_severity_score,
                   CASE WHEN position(' / ' in v.affected_file) > 0 THEN split_part(v.affected_file, ' / ', 1)
                        WHEN v.affected_file !~ '^[^/]+/[^/]+$' THEN v.affected_file END AS host,
                   CASE WHEN position(' / ' in v.affected_file) > 0 THEN split_part(v.affected_file, ' / ', 2)
                        WHEN v.affected_file ~ '^[^/]+/[^/]+$' THEN v.affected_file END AS service
            FROM vulnerabilities v JOIN scanner_reports r ON r.id = v.scanner_report_id
            WHERE r.origin = 'legacy' AND r.scanner = 'openvas'
        ) recovered
        ON CONFLICT (finding_id) DO NOTHING
    """))

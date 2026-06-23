from __future__ import annotations

from collections.abc import Sequence

import psycopg2
from psycopg2.extras import Json, execute_values

from .agent import Analysis, validation_status
from .parser import ParsedLog


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS log_events (
    id BIGSERIAL PRIMARY KEY,
    source_file TEXT NOT NULL,
    raw_line TEXT NOT NULL,
    format_name TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ,
    raw_timestamp TEXT,
    ip_address TEXT,
    http_method TEXT,
    request_path TEXT,
    protocol TEXT,
    status_code INTEGER,
    response_bytes BIGINT,
    referrer TEXT,
    user_agent TEXT,
    response_time_ms INTEGER,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS analyses (
    id BIGSERIAL PRIMARY KEY,
    log_event_id BIGINT NOT NULL UNIQUE REFERENCES log_events(id) ON DELETE CASCADE,
    log_type TEXT NOT NULL CHECK (log_type IN ('system', 'application', 'security')),
    log_type_confidence DOUBLE PRECISION NOT NULL,
    incident_prediction BOOLEAN NOT NULL,
    incident_confidence DOUBLE PRECISION NOT NULL,
    severity TEXT NOT NULL,
    reasons JSONB NOT NULL,
    ground_truth BOOLEAN,
    validation_status TEXT NOT NULL,
    analyzed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS analyst_reviews (
    id BIGSERIAL PRIMARY KEY,
    log_event_id BIGINT NOT NULL REFERENCES log_events(id) ON DELETE CASCADE,
    ground_truth BOOLEAN NOT NULL,
    reviewer TEXT NOT NULL,
    notes TEXT,
    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_log_events_timestamp ON log_events(event_timestamp);
CREATE INDEX IF NOT EXISTS idx_log_events_status ON log_events(status_code);
CREATE INDEX IF NOT EXISTS idx_analyses_type ON analyses(log_type);
CREATE INDEX IF NOT EXISTS idx_analyses_validation ON analyses(validation_status);
"""


def connect(database_url: str):
    return psycopg2.connect(database_url)


def create_schema(connection) -> None:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute(SCHEMA_SQL)


def insert_batch(
    connection,
    source_file: str,
    records: Sequence[tuple[ParsedLog, Analysis]],
) -> int:
    if not records:
        return 0

    log_rows = [
        (
            source_file,
            log.raw_line,
            log.format_name,
            log.event_timestamp,
            log.raw_timestamp,
            log.ip_address,
            log.method,
            log.path,
            log.protocol,
            log.status_code,
            log.response_bytes,
            log.referrer,
            log.user_agent,
            log.response_time_ms,
        )
        for log, _ in records
    ]

    with connection:
        with connection.cursor() as cursor:
            ids = execute_values(
                cursor,
                """
                INSERT INTO log_events (
                    source_file, raw_line, format_name, event_timestamp,
                    raw_timestamp, ip_address, http_method, request_path,
                    protocol, status_code, response_bytes, referrer,
                    user_agent, response_time_ms
                ) VALUES %s
                RETURNING id
                """,
                log_rows,
                page_size=len(log_rows),
                fetch=True,
            )
            analysis_rows = [
                (
                    row_id[0],
                    analysis.log_type,
                    analysis.log_type_confidence,
                    analysis.incident_prediction,
                    analysis.incident_confidence,
                    analysis.severity,
                    Json(list(analysis.reasons)),
                    analysis.ground_truth,
                    analysis.validation_status,
                )
                for row_id, (_, analysis) in zip(ids, records, strict=True)
            ]
            execute_values(
                cursor,
                """
                INSERT INTO analyses (
                    log_event_id, log_type, log_type_confidence,
                    incident_prediction, incident_confidence, severity,
                    reasons, ground_truth, validation_status
                ) VALUES %s
                """,
                analysis_rows,
                page_size=len(analysis_rows),
            )
    return len(records)


def add_review(
    connection,
    log_event_id: int,
    ground_truth: bool,
    reviewer: str,
    notes: str | None = None,
) -> str:
    with connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT incident_prediction
                FROM analyses
                WHERE log_event_id = %s
                """,
                (log_event_id,),
            )
            row = cursor.fetchone()
            if row is None:
                raise ValueError(f"No analysis exists for log_event_id={log_event_id}")

            status = validation_status(bool(row[0]), ground_truth)
            cursor.execute(
                """
                INSERT INTO analyst_reviews (log_event_id, ground_truth, reviewer, notes)
                VALUES (%s, %s, %s, %s)
                """,
                (log_event_id, ground_truth, reviewer, notes),
            )
            cursor.execute(
                """
                UPDATE analyses
                SET ground_truth = %s, validation_status = %s
                WHERE log_event_id = %s
                """,
                (ground_truth, status, log_event_id),
            )
    return status

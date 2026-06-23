"""This file starts FastAPI, exposes the backend API, and serves the browser dashboard."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.analyzer import analyzer, validation_status
from app.config import get_settings
from app.database import SessionLocal, create_tables, get_database
from app.models import LogRecord
from app.parsers import iter_uploaded_records
from app.schemas import (
    AnalyzeLogRequest,
    LogRecordResponse,
    MetricsResponse,
    ModelMetricsResponse,
    ReviewRequest,
    UploadResponse,
)


BASE_DIRECTORY = Path(__file__).resolve().parent
STATIC_DIRECTORY = BASE_DIRECTORY / "static"
settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    create_tables()
    database = SessionLocal()
    try:
        reviewed_examples = _reviewed_training_examples(database)
        analyzer.train_incident_model(reviewed_examples)
    finally:
        database.close()
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=STATIC_DIRECTORY), name="static")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "index.html")


@app.get("/model", include_in_schema=False)
def model_page() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "model.html")


@app.get("/upload", include_in_schema=False)
def upload_page() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "upload.html")


@app.get("/analyze", include_in_schema=False)
def analyze_page() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "analyze.html")


@app.get("/results", include_in_schema=False)
def results_page() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "results.html")


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/model", response_model=ModelMetricsResponse)
def model_metrics() -> ModelMetricsResponse:
    return _model_response()


@app.post("/api/model/train", response_model=ModelMetricsResponse)
def train_model(
    database: Session = Depends(get_database),
) -> ModelMetricsResponse:
    reviewed_examples = _reviewed_training_examples(database)
    analyzer.train_incident_model(reviewed_examples)

    records = list(database.scalars(select(LogRecord)))
    for record in records:
        result = analyzer.analyze(record.raw_log, record.ground_truth)
        record.incident_prediction = result.incident_prediction
        record.incident_confidence = result.incident_confidence
        record.severity = result.severity
        record.explanation = result.explanation
        record.validation_status = result.validation_status
    database.commit()
    return _model_response()


@app.post("/api/logs/analyze", response_model=LogRecordResponse)
def analyze_single_log(
    payload: AnalyzeLogRequest,
    database: Session = Depends(get_database),
) -> LogRecord:
    record = _build_record(
        raw_log=payload.raw_log,
        source_file="manual",
        ground_truth=payload.ground_truth,
    )
    database.add(record)
    database.commit()
    database.refresh(record)
    return record


@app.post("/api/logs/upload", response_model=UploadResponse)
async def upload_dataset(
    file: UploadFile = File(...),
    maximum_records: int = Form(default=5_000, ge=1, le=100_000),
    database: Session = Depends(get_database),
) -> UploadResponse:
    if maximum_records > settings.maximum_upload_records:
        maximum_records = settings.maximum_upload_records

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")

    processed = 0
    skipped = 0
    batch: list[LogRecord] = []
    try:
        for raw_log, ground_truth in iter_uploaded_records(file.filename or "upload", content):
            if processed >= maximum_records:
                skipped += 1
                break
            if not raw_log.strip():
                skipped += 1
                continue
            batch.append(
                _build_record(
                    raw_log=raw_log,
                    source_file=file.filename or "upload",
                    ground_truth=ground_truth,
                )
            )
            processed += 1
            if len(batch) >= 500:
                database.add_all(batch)
                database.commit()
                batch.clear()
        if batch:
            database.add_all(batch)
            database.commit()
    except (ValueError, UnicodeError) as error:
        database.rollback()
        raise HTTPException(status_code=400, detail=f"Could not parse dataset: {error}") from error

    return UploadResponse(
        filename=file.filename or "upload",
        processed=processed,
        skipped=skipped,
    )


@app.get("/api/logs", response_model=list[LogRecordResponse])
def list_logs(
    log_type: str | None = None,
    validation_status_filter: str | None = Query(default=None, alias="validation_status"),
    limit: int = Query(default=100, ge=1, le=500),
    database: Session = Depends(get_database),
) -> list[LogRecord]:
    statement = select(LogRecord)
    if log_type:
        statement = statement.where(LogRecord.log_type == log_type)
    if validation_status_filter:
        statement = statement.where(
            LogRecord.validation_status == validation_status_filter
        )
    statement = statement.order_by(LogRecord.id.desc()).limit(limit)
    return list(database.scalars(statement))


@app.patch("/api/logs/{record_id}/review", response_model=LogRecordResponse)
def review_log(
    record_id: int,
    payload: ReviewRequest,
    database: Session = Depends(get_database),
) -> LogRecord:
    record = database.get(LogRecord, record_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Log record not found.")

    record.ground_truth = payload.ground_truth
    record.analyst_note = payload.analyst_note
    record.validation_status = validation_status(
        record.incident_prediction,
        payload.ground_truth,
    )
    database.commit()
    database.refresh(record)
    return record


@app.delete("/api/logs")
def delete_all_logs(
    database: Session = Depends(get_database),
) -> dict[str, int]:
    total = database.scalar(select(func.count()).select_from(LogRecord)) or 0
    database.execute(delete(LogRecord))
    database.commit()
    return {"deleted": total}


@app.get("/api/metrics", response_model=MetricsResponse)
def metrics(
    database: Session = Depends(get_database),
) -> MetricsResponse:
    records = list(database.scalars(select(LogRecord)))
    log_types = _count_values(record.log_type for record in records)
    severities = _count_values(record.severity for record in records)
    validation = _count_values(record.validation_status for record in records)

    true_positive = validation.get("TRUE_POSITIVE", 0)
    true_negative = validation.get("TRUE_NEGATIVE", 0)
    false_positive = validation.get("FALSE_POSITIVE", 0)
    false_negative = validation.get("FALSE_NEGATIVE", 0)
    reviewed = true_positive + true_negative + false_positive + false_negative

    accuracy = (
        (true_positive + true_negative) / reviewed
        if reviewed
        else None
    )
    precision_denominator = true_positive + false_positive
    precision = (
        true_positive / precision_denominator
        if precision_denominator
        else None
    )
    recall_denominator = true_positive + false_negative
    recall = (
        true_positive / recall_denominator
        if recall_denominator
        else None
    )

    return MetricsResponse(
        total_logs=len(records),
        predicted_incidents=sum(
            1 for record in records if record.incident_prediction
        ),
        reviewed_logs=reviewed,
        log_types=log_types,
        severities=severities,
        validation=validation,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
    )


def _build_record(
    raw_log: str,
    source_file: str,
    ground_truth: bool | None,
) -> LogRecord:
    result = analyzer.analyze(raw_log, ground_truth)
    return LogRecord(
        source_file=source_file,
        raw_log=raw_log,
        log_type=result.log_type,
        type_confidence=result.type_confidence,
        incident_prediction=result.incident_prediction,
        incident_confidence=result.incident_confidence,
        severity=result.severity,
        explanation=result.explanation,
        ground_truth=ground_truth,
        validation_status=result.validation_status,
    )


def _count_values(values) -> dict[str, int]:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


def _reviewed_training_examples(database: Session) -> list[tuple[str, bool]]:
    statement = select(LogRecord.raw_log, LogRecord.ground_truth).where(
        LogRecord.ground_truth.is_not(None)
    )
    return [
        (raw_log, bool(ground_truth))
        for raw_log, ground_truth in database.execute(statement)
    ]


def _model_response() -> ModelMetricsResponse:
    metrics = analyzer.model_metrics
    if metrics is None:
        raise HTTPException(status_code=503, detail="The model has not been trained.")
    return ModelMetricsResponse(
        accuracy=metrics.accuracy,
        precision=metrics.precision,
        recall=metrics.recall,
        f1_score=metrics.f1_score,
        training_samples=metrics.training_samples,
        held_out_samples=metrics.held_out_samples,
        reviewed_samples=metrics.reviewed_samples,
        trained_at=metrics.trained_at,
        note=(
            "Metrics use a fixed held-out demonstration set. "
            "Production accuracy requires a larger independent dataset from your environment."
        ),
    )

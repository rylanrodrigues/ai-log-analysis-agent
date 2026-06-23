"""This file defines and validates the JSON data accepted and returned by the API."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AnalyzeLogRequest(BaseModel):
    raw_log: str = Field(min_length=1, max_length=50_000)
    ground_truth: bool | None = None


class ReviewRequest(BaseModel):
    ground_truth: bool
    analyst_note: str | None = Field(default=None, max_length=2_000)


class LogRecordResponse(BaseModel):
    id: int
    source_file: str
    raw_log: str
    log_type: str
    type_confidence: float
    incident_prediction: bool
    incident_confidence: float
    severity: str
    explanation: str
    ground_truth: bool | None
    validation_status: str
    analyst_note: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UploadResponse(BaseModel):
    filename: str
    processed: int
    skipped: int


class MetricsResponse(BaseModel):
    total_logs: int
    predicted_incidents: int
    reviewed_logs: int
    log_types: dict[str, int]
    severities: dict[str, int]
    validation: dict[str, int]
    accuracy: float | None
    precision: float | None
    recall: float | None


class ModelMetricsResponse(BaseModel):
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    training_samples: int
    held_out_samples: int
    reviewed_samples: int
    trained_at: datetime
    note: str

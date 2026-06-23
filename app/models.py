"""This file defines the PostgreSQL table used to store logs, predictions, and analyst reviews."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class LogRecord(Base):
    __tablename__ = "log_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_file: Mapped[str] = mapped_column(String(255), default="manual")
    raw_log: Mapped[str] = mapped_column(Text)

    log_type: Mapped[str] = mapped_column(String(40), index=True)
    type_confidence: Mapped[float] = mapped_column(Float)

    incident_prediction: Mapped[bool] = mapped_column(Boolean, index=True)
    incident_confidence: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(30), index=True)
    explanation: Mapped[str] = mapped_column(Text)

    ground_truth: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    validation_status: Mapped[str] = mapped_column(String(40), index=True)
    analyst_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )


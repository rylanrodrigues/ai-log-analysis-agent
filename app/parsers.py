"""This file converts uploaded LOG, TXT, CSV, JSON, JSONL, and ZIP datasets into individual records."""

import csv
import io
import json
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any


LOG_FIELDS = (
    "raw_log",
    "log",
    "message",
    "event",
    "description",
    "content",
)
LABEL_FIELDS = (
    "ground_truth",
    "is_incident",
    "incident",
    "actual",
    "label",
)


def parse_boolean_label(value: Any) -> bool | None:
    if value is None:
        return None
    normalized = str(value).strip().lower()
    if normalized in {"true", "1", "yes", "incident", "attack", "malicious", "positive"}:
        return True
    if normalized in {"false", "0", "no", "normal", "benign", "negative"}:
        return False
    return None


def record_from_mapping(record: dict[str, Any]) -> tuple[str, bool | None]:
    raw_log = ""
    for field in LOG_FIELDS:
        value = record.get(field)
        if value is not None and value != "":
            raw_log = str(value)
            break
    if not raw_log:
        raw_log = json.dumps(record, ensure_ascii=False, default=str)

    ground_truth = None
    for field in LABEL_FIELDS:
        if field in record:
            ground_truth = parse_boolean_label(record[field])
            if ground_truth is not None:
                break
    return raw_log, ground_truth


def iter_uploaded_records(
    filename: str,
    content: bytes,
) -> Iterator[tuple[str, bool | None]]:
    extension = Path(filename).suffix.lower()
    if extension == ".zip":
        yield from _iter_zip(content)
    elif extension == ".csv":
        yield from _iter_csv(content)
    elif extension == ".json":
        yield from _iter_json(content)
    elif extension in {".jsonl", ".ndjson"}:
        yield from _iter_json_lines(content)
    else:
        yield from _iter_plain_text(content)


def _iter_plain_text(content: bytes) -> Iterator[tuple[str, bool | None]]:
    text = content.decode("utf-8", errors="replace")
    for line in text.splitlines():
        if line.strip():
            yield line.strip(), None


def _iter_csv(content: bytes) -> Iterator[tuple[str, bool | None]]:
    text = content.decode("utf-8-sig", errors="replace")
    for row in csv.DictReader(io.StringIO(text)):
        yield record_from_mapping(dict(row))


def _iter_json(content: bytes) -> Iterator[tuple[str, bool | None]]:
    payload = json.loads(content.decode("utf-8-sig", errors="replace"))
    records = payload if isinstance(payload, list) else [payload]
    for record in records:
        if isinstance(record, dict):
            yield record_from_mapping(record)
        else:
            yield str(record), None


def _iter_json_lines(content: bytes) -> Iterator[tuple[str, bool | None]]:
    text = content.decode("utf-8-sig", errors="replace")
    for line in text.splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if isinstance(record, dict):
            yield record_from_mapping(record)
        else:
            yield str(record), None


def _iter_zip(content: bytes) -> Iterator[tuple[str, bool | None]]:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        supported = {
            ".log",
            ".txt",
            ".csv",
            ".json",
            ".jsonl",
            ".ndjson",
        }
        for member in archive.infolist():
            extension = Path(member.filename).suffix.lower()
            if member.is_dir() or extension not in supported:
                continue
            with archive.open(member) as file:
                if extension in {".log", ".txt"}:
                    for line in io.TextIOWrapper(file, encoding="utf-8", errors="replace"):
                        if line.strip():
                            yield line.strip(), None
                elif extension in {".jsonl", ".ndjson"}:
                    for line in io.TextIOWrapper(file, encoding="utf-8", errors="replace"):
                        if not line.strip():
                            continue
                        record = json.loads(line)
                        if isinstance(record, dict):
                            yield record_from_mapping(record)
                        else:
                            yield str(record), None
                elif extension == ".csv":
                    text_stream = io.TextIOWrapper(
                        file,
                        encoding="utf-8-sig",
                        errors="replace",
                    )
                    for row in csv.DictReader(text_stream):
                        yield record_from_mapping(dict(row))
                else:
                    yield from _iter_json(file.read())

from __future__ import annotations

import zipfile
from collections.abc import Iterator
from pathlib import Path

from .agent import LogAnalysisAgent
from .database import insert_batch
from .parser import parse_log_line


def iter_archive_lines(
    archive_path: str | Path,
    member_name: str = "logfiles.log",
) -> Iterator[str]:
    with zipfile.ZipFile(archive_path) as archive:
        with archive.open(member_name) as stream:
            for raw_line in stream:
                yield raw_line.decode("utf-8", errors="replace")


def analyze_archive(
    connection,
    archive_path: str | Path,
    *,
    member_name: str = "logfiles.log",
    limit: int | None = 50_000,
    batch_size: int = 2_000,
    agent: LogAnalysisAgent | None = None,
) -> int:
    active_agent = agent or LogAnalysisAgent()
    batch = []
    total = 0

    for line_number, line in enumerate(
        iter_archive_lines(archive_path, member_name),
        start=1,
    ):
        if limit is not None and line_number > limit:
            break
        parsed = parse_log_line(line)
        batch.append((parsed, active_agent.analyze(parsed)))

        if len(batch) >= batch_size:
            total += insert_batch(connection, member_name, batch)
            batch.clear()

    if batch:
        total += insert_batch(connection, member_name, batch)
    return total

from __future__ import annotations

import argparse
import os

from .database import connect, create_schema
from .pipeline import analyze_archive


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze logs and store results in PostgreSQL.")
    parser.add_argument("archive", help="Path to archive.zip")
    parser.add_argument("--member", default="logfiles.log", help="Log filename inside the ZIP")
    parser.add_argument("--limit", type=int, default=50_000, help="Rows to process; use 0 for all")
    parser.add_argument("--batch-size", type=int, default=2_000)
    args = parser.parse_args()

    database_url = os.getenv(
        "DATABASE_URL",
        "postgresql://log_agent:log_agent_password@localhost:5432/log_analysis",
    )
    connection = connect(database_url)
    try:
        create_schema(connection)
        total = analyze_archive(
            connection,
            args.archive,
            member_name=args.member,
            limit=None if args.limit == 0 else args.limit,
            batch_size=args.batch_size,
        )
    finally:
        connection.close()
    print(f"Analyzed and stored {total:,} log records.")


if __name__ == "__main__":
    main()

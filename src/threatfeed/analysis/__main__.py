"""`python -m threatfeed.analysis` — listing survival per feed, from `listing_events`."""

import argparse
import logging

from threatfeed.analysis.service import summarize
from threatfeed.db.session import get_session_factory


def build_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="python -m threatfeed.analysis",
        description=(
            "How long each feed's claim lasts: listing durations from the transition log. "
            "Run against the hosted store with the POSTGRES_* overrides from docs/deploy.md."
        ),
    )


def main() -> int:
    build_parser().parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5.5s [%(name)s] %(message)s")

    with get_session_factory()() as session:
        entries = summarize(session)

    if not entries:
        print("No listing events recorded yet.")
        return 0

    headers = (
        "FEED",
        "CLOSED",
        "MEDIAN_H",
        "P90_H",
        ">48H",
        ">7D",
        "CENSORED",
        "CENSOR_MIN_H",
        "UNMATCHED",
    )
    rows = [
        (
            entry.feed,
            entry.closed,
            f"{entry.median_hours:.1f}",
            f"{entry.p90_hours:.1f}",
            f"{entry.survive_48h:.0%}",
            f"{entry.survive_7d:.0%}",
            entry.censored,
            f"{entry.censored_min_hours:.1f}",
            entry.unmatched_delistings,
        )
        for entry in entries
    ]
    widths = [max(len(str(cell)) for cell in column) for column in zip(headers, *rows, strict=True)]
    for row in (headers, *rows):
        print(
            "  ".join(
                str(cell).ljust(width) for cell, width in zip(row, widths, strict=True)
            ).rstrip()
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Totals exposed by `/stats`."""

from pydantic import BaseModel


class StatsOut(BaseModel):
    total: int
    # Indicators at least one feed still lists; `by_source` counts all provenance rows, while
    # `listed_by_source` counts only the rows still listed by that feed. `listed_by_type` counts
    # listed indicators per type, with every type present so the contract is stable.
    listed: int
    # Every indicator type is present, including zeros, so the contract is stable.
    by_type: dict[str, int]
    by_source: dict[str, int]
    listed_by_source: dict[str, int]
    listed_by_type: dict[str, int]

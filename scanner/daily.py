"""Once-a-day maintenance run by the worker process on each schedule poll."""
from __future__ import annotations


def run_daily_tasks() -> bool:
    """Run the daily tasks if they are due. Returns True when work ran."""
    return False

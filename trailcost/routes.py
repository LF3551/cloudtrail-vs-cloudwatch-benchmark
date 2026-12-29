"""What the same CloudTrail events cost on each route out of CloudTrail.

Pure arithmetic on list prices from prices.json. No AWS calls.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

GB = 1024**3
DEFAULT_EVENT_BYTES = 1500  # AWS's own average, see the CloudTrail FAQ


def load_prices(path: str | Path | None = None) -> dict:
    path = Path(path) if path else Path(__file__).resolve().parent.parent / "prices.json"
    return json.loads(path.read_text())


@dataclass(frozen=True)
class Route:
    key: str
    label: str
    per_100k: float
    note: str


def gb_for(events: float, event_bytes: float) -> float:
    return events * event_bytes / GB


def routes(prices: dict, event_bytes: float = DEFAULT_EVENT_BYTES) -> list[Route]:
    """Price of 100,000 management events on every route, cheapest first."""
    ct = prices["cloudtrail"]
    cwl = prices["cloudwatch_logs"]
    gb = gb_for(100_000, event_bytes)
    out = [
        Route("event_history", "Event history (90 days)", 0.0, "on by default, no setup"),
        Route("eventbridge", "EventBridge rule on the default bus", 0.0, "per rule match, no archive"),
        Route(
            "trail_first",
            "First trail to S3",
            ct["management_first_copy_per_100k"],
            "first copy in each Region is free; S3 storage extra",
        ),
        Route(
            "trail_to_cwl",
            "First trail, also sent to a log group",
            gb * cwl["ingest_standard_per_gb"],
            "CloudWatch Logs ingestion, Standard class",
        ),
        Route(
            "direct_cwl",
            "Direct integration to CloudWatch Logs",
            gb * (ct["direct_cloudwatch_delivery_per_gb"] + cwl["ingest_standard_per_gb"]),
            "CloudTrail delivery plus CloudWatch ingestion, no trail",
        ),
        Route(
            "lake",
            "CloudTrail Lake, one-year option",
            gb * ct["lake_one_year_ingest_per_gb"],
            "closed to new customers since May 31, 2026",
        ),
        Route(
            "guardduty",
            "GuardDuty analysis",
            prices["guardduty"]["management_event_analysis_per_million"] / 10,
            "its own stream; no trail needed",
        ),
        Route(
            "trail_extra",
            "Second trail (additional copy)",
            ct["management_additional_copy_per_100k"],
            "every further copy of the same events",
        ),
    ]
    return sorted(out, key=lambda r: r.per_100k)


def monthly(prices: dict, events_per_month: float, event_bytes: float, *, extra_copies: int = 0,
            cwl_trails: int = 0, direct_cwl: bool = False, insight_types: int = 0,
            data_events_per_month: float = 0.0) -> dict[str, float]:
    """Monthly CloudTrail-related bill for one account and Region, by line."""
    ct = prices["cloudtrail"]
    cwl = prices["cloudwatch_logs"]
    gb = gb_for(events_per_month, event_bytes)
    lines = {
        "additional_copies": extra_copies * events_per_month / 100_000 * ct["management_additional_copy_per_100k"],
        "cloudwatch_ingest": cwl_trails * gb * cwl["ingest_standard_per_gb"],
        "direct_delivery": (gb * (ct["direct_cloudwatch_delivery_per_gb"] + cwl["ingest_standard_per_gb"])) if direct_cwl else 0.0,
        "insights": insight_types * events_per_month / 100_000 * ct["insights_management_per_100k_per_type"],
        "data_events": data_events_per_month / 100_000 * ct["data_event_per_100k"],
    }
    lines["total"] = sum(lines.values())
    return lines

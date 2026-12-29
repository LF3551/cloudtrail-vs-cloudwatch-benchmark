"""Read-only audit of CloudTrail trails: who pays for which copy of which event.

Every AWS call here is a Describe/Get/List/Lookup. Nothing is created or changed.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .routes import DEFAULT_EVENT_BYTES, gb_for

HOURS_PER_MONTH = 730
ACCOUNT_RE = re.compile(r"\b\d{12}\b")


def redact(text: str) -> str:
    """Replace any 12-digit account id with the documentation placeholder."""
    return ACCOUNT_RE.sub("123456789012", text)


@dataclass
class TrailScope:
    """What one trail records, reduced to the facts that decide the bill."""

    management_read: bool = False
    management_write: bool = False
    excluded_sources: set = field(default_factory=set)
    data_selectors: list = field(default_factory=list)  # [{"type": str, "filtered": bool}]
    unknown: bool = False  # selectors could not be read (shadow of an organization trail)


def parse_selectors(resp: dict) -> TrailScope:
    """Reduce GetEventSelectors output (basic or advanced) to a TrailScope."""
    scope = TrailScope()
    for sel in resp.get("EventSelectors") or []:
        if sel.get("IncludeManagementEvents", True):
            rw = sel.get("ReadWriteType", "All")
            scope.management_read |= rw in ("All", "ReadOnly")
            scope.management_write |= rw in ("All", "WriteOnly")
            scope.excluded_sources |= set(sel.get("ExcludeManagementEventSources") or [])
        for res in sel.get("DataResources") or []:
            values = res.get("Values") or []
            # "arn:aws:s3" or "arn:aws:lambda" alone means every bucket or function.
            broad = any(v.rstrip(":") in ("arn:aws:s3", "arn:aws:lambda", "arn:aws:dynamodb") for v in values)
            scope.data_selectors.append({"type": res.get("Type", "?"), "filtered": not broad})

    for sel in resp.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in sel.get("FieldSelectors") or []}
        category = (fields.get("eventCategory", {}).get("Equals") or [""])[0]
        if category == "Management":
            read_only = fields.get("readOnly", {}).get("Equals")
            scope.management_read |= read_only in (None, ["true"])
            scope.management_write |= read_only in (None, ["false"])
            scope.excluded_sources |= set(fields.get("eventSource", {}).get("NotEquals") or [])
        elif category in ("Data", "NetworkActivity"):
            rtype = (fields.get("resources.type", {}).get("Equals") or ["?"])[0]
            narrowing = set(fields) - {"eventCategory", "resources.type"}
            scope.data_selectors.append({"type": rtype, "filtered": bool(narrowing)})
    return scope


@dataclass
class Trail:
    arn: str
    name: str
    home_region: str
    multi_region: bool
    organization: bool
    log_group_arn: str | None
    scope: TrailScope
    logging: bool | None = None
    insight_types: list = field(default_factory=list)

    def covers(self, region: str) -> bool:
        return self.multi_region or self.home_region == region


def collect_trails(session, regions: list[str]) -> list[Trail]:
    """All trails visible to the account, including shadows of multi-Region and organization trails."""
    seen: dict[str, dict] = {}
    for region in regions:
        ct = session.client("cloudtrail", region_name=region)
        for t in ct.describe_trails(includeShadowTrails=True).get("trailList", []):
            seen.setdefault(t["TrailARN"], t)

    trails = []
    for arn, t in sorted(seen.items()):
        home = t["HomeRegion"]
        ct = session.client("cloudtrail", region_name=home)
        trail = Trail(
            arn=arn,
            name=t["Name"],
            home_region=home,
            multi_region=bool(t.get("IsMultiRegionTrail")),
            organization=bool(t.get("IsOrganizationTrail")),
            log_group_arn=t.get("CloudWatchLogsLogGroupArn"),
            scope=TrailScope(),
        )
        try:
            trail.scope = parse_selectors(ct.get_event_selectors(TrailName=arn))
        except Exception:  # member accounts cannot read an organization trail's selectors
            trail.scope = TrailScope(management_read=True, management_write=True, unknown=True)
        try:
            trail.logging = ct.get_trail_status(Name=arn).get("IsLogging")
        except Exception:
            trail.logging = None
        try:
            ins = ct.get_insight_selectors(TrailName=arn).get("InsightSelectors") or []
            trail.insight_types = [i["InsightType"] for i in ins]
        except Exception:
            trail.insight_types = []
        trails.append(trail)
    return trails


@dataclass
class Sample:
    """Management events seen in Event history for one Region."""

    region: str
    events: int = 0
    bytes: int = 0
    read_only: int = 0
    by_source: dict = field(default_factory=dict)
    span_hours: float = 0.0
    truncated: bool = False

    @property
    def per_month(self) -> float:
        return self.events / self.span_hours * HOURS_PER_MONTH if self.span_hours else 0.0

    @property
    def avg_bytes(self) -> float:
        return self.bytes / self.events if self.events else DEFAULT_EVENT_BYTES

    @property
    def read_share(self) -> float:
        return self.read_only / self.events if self.events else 0.5

    def share(self, source: str) -> float:
        return self.by_source.get(source, 0) / self.events if self.events else 0.0


def sample_events(session, region: str, hours: float = 24, max_pages: int = 40, pause: float = 0.55,
                  now: datetime | None = None) -> Sample:
    """Count and weigh recent management events. LookupEvents is free and limited to 2 calls a second."""
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    ct = session.client("cloudtrail", region_name=region)
    sample = Sample(region=region)
    oldest = now
    token = None
    for page in range(max_pages):
        kwargs = {"StartTime": start, "EndTime": now, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        resp = ct.lookup_events(**kwargs)
        for ev in resp.get("Events", []):
            raw = ev.get("CloudTrailEvent") or "{}"
            sample.events += 1
            sample.bytes += len(raw.encode())
            sample.read_only += ev.get("ReadOnly") == "true"
            src = ev.get("EventSource", "?")
            sample.by_source[src] = sample.by_source.get(src, 0) + 1
            oldest = min(oldest, ev.get("EventTime", now))
        token = resp.get("NextToken")
        if not token:
            break
        if pause:
            time.sleep(pause)
    else:
        sample.truncated = True
    # If the page cap cut the walk short, the sample covers only the newest stretch.
    covered = (now - oldest) if sample.truncated else (now - start)
    sample.span_hours = max(covered.total_seconds() / 3600, 1 / 60)
    return sample


def log_group_facts(session, arn: str) -> dict:
    """Retention and class of the log group a trail delivers to."""
    # arn:aws:logs:<region>:<account>:log-group:<name>:*
    parts = arn.split(":")
    region, name = parts[3], parts[6]
    logs = session.client("logs", region_name=region)
    for g in logs.describe_log_groups(logGroupNamePrefix=name).get("logGroups", []):
        if g["logGroupName"] == name:
            return {
                "name": name,
                "retention_days": g.get("retentionInDays"),
                "class": g.get("logGroupClass", "STANDARD"),
                "stored_bytes": g.get("storedBytes", 0),
            }
    return {"name": name, "retention_days": None, "class": "?", "stored_bytes": 0}


def findings_for(trails: list[Trail], regions: list[str], samples: dict[str, Sample], prices: dict,
                 log_groups: dict[str, dict] | None = None) -> list[dict]:
    """Turn the collected facts into findings with a monthly price where one can be estimated."""
    ct = prices["cloudtrail"]
    cwl = prices["cloudwatch_logs"]
    log_groups = log_groups or {}
    out: list[dict] = []

    for region in regions:
        active = [t for t in trails if t.covers(region) and t.logging is not False]
        writers = [t for t in active if t.scope.management_write]
        readers = [t for t in active if t.scope.management_read]
        # KMS calls such as Decrypt and GenerateDataKey are read-only management events.
        kms_readers = [t for t in readers if "kms.amazonaws.com" not in t.scope.excluded_sources]
        extra_w, extra_r = max(len(writers) - 1, 0), max(len(readers) - 1, 0)
        extra_kms = max(len(kms_readers) - 1, 0)
        if not (extra_w or extra_r):
            continue
        s = samples.get(region)
        usd = None
        detail = (f"{len(writers)} trails record write management events and {len(readers)} record read events "
                  f"here: {', '.join(sorted({t.name for t in writers + readers}))}. "
                  "Only the first copy in a Region is free.")
        if s and s.events:
            kms = min(s.share("kms.amazonaws.com"), s.read_share)
            paid = s.per_month * ((1 - s.read_share) * extra_w + (s.read_share - kms) * extra_r + kms * extra_kms)
            usd = paid / 100_000 * ct["management_additional_copy_per_100k"]
            detail += f" About {paid:,.0f} paid events a month at the sampled rate."
        out.append({"id": "duplicate-management-copy", "severity": "high", "region": region,
                    "title": "More than one trail records the same management events",
                    "detail": detail, "monthly_usd": usd})

        if extra_kms:
            share = f" KMS was {s.share('kms.amazonaws.com'):.0%} of sampled events." if s and s.events else ""
            out.append({"id": "kms-on-paid-copy", "severity": "medium", "region": region,
                        "title": "AWS KMS events are recorded more than once",
                        "detail": (f"{len(kms_readers)} trails record read events without excluding "
                                   f"kms.amazonaws.com: {', '.join(sorted(t.name for t in kms_readers))}.{share}"),
                        "monthly_usd": None})

    for t in trails:
        if t.logging is False:
            out.append({"id": "trail-not-logging", "severity": "info", "region": t.home_region,
                        "title": "Trail exists but logging is off",
                        "detail": f"{t.name} delivers nothing. Delete it or turn it on.", "monthly_usd": None})
        broad = [d["type"] for d in t.scope.data_selectors if not d["filtered"]]
        if broad and t.logging is not False:
            out.append({"id": "broad-data-events", "severity": "high", "region": t.home_region,
                        "title": "Data events recorded without a filter",
                        "detail": (f"{t.name} records every data event for {', '.join(sorted(set(broad)))}. "
                                   f"Each costs ${ct['data_event_per_100k']:.2f} per 100,000; volume is not visible "
                                   "in Event history, read it from the bill (usage type DataEventsRecorded)."),
                        "monthly_usd": None})
        if t.insight_types and t.logging is not False:
            s = samples.get(t.home_region)
            usd = None
            if s and s.events:
                writes = s.per_month * (1 - s.read_share)
                usd = len(t.insight_types) * writes / 100_000 * ct["insights_management_per_100k_per_type"]
            out.append({"id": "insights-enabled", "severity": "info", "region": t.home_region,
                        "title": "CloudTrail Insights is on",
                        "detail": (f"{t.name}: {', '.join(t.insight_types)}. Billed per 100,000 events analyzed, "
                                   "per insight type; the estimate assumes write management events only."),
                        "monthly_usd": usd})
        if t.log_group_arn and t.logging is not False:
            facts = log_groups.get(t.arn, {})
            s = samples.get(t.home_region)
            usd, note = None, ""
            if s and s.events:
                recorded = ((1 - s.read_share) if t.scope.management_write else 0.0) + \
                           (s.read_share if t.scope.management_read else 0.0)
                usd = gb_for(s.per_month * recorded, s.avg_bytes) * cwl["ingest_standard_per_gb"]
                if t.multi_region:
                    note = " Estimate covers the home Region only."
            keep = facts.get("retention_days")
            kept_for = "never expires" if keep is None else f"{keep} day{'s' if keep != 1 else ''}"
            out.append({"id": "cloudwatch-delivery", "severity": "medium" if keep is None else "info",
                        "region": t.home_region,
                        "title": "Trail also delivers to CloudWatch Logs",
                        "detail": (f"{t.name} -> log group {facts.get('name', '?')}, retention {kept_for}. "
                                   f"Ingestion is ${cwl['ingest_standard_per_gb']:.2f} per GB, storage "
                                   f"${cwl['storage_per_gb_month']:.2f} per GB-month.{note}"),
                        "monthly_usd": usd})
    order = {"high": 0, "medium": 1, "info": 2}
    return sorted(out, key=lambda f: (order[f["severity"]], -(f["monthly_usd"] or 0), f["region"]))


def enabled_regions(session) -> list[str]:
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
    return sorted(r["RegionName"] for r in ec2.describe_regions(AllRegions=False)["Regions"])


def run(session, prices: dict, regions: list[str] | None = None, sample_regions: list[str] | None = None,
        hours: float = 24, max_pages: int = 40) -> dict:
    regions = regions or enabled_regions(session)
    trails = collect_trails(session, regions)
    busy = sample_regions if sample_regions is not None else sorted(
        {r for r in regions if sum(t.covers(r) for t in trails) > 0})
    samples = {r: sample_events(session, r, hours=hours, max_pages=max_pages) for r in busy}
    groups = {}
    for t in trails:
        if t.log_group_arn:
            try:
                groups[t.arn] = log_group_facts(session, t.log_group_arn)
            except Exception:
                groups[t.arn] = {}
    return {
        "regions": regions,
        "trails": trails,
        "samples": samples,
        "findings": findings_for(trails, regions, samples, prices, groups),
    }


def to_json(result: dict) -> str:
    def enc(o):
        if isinstance(o, set):
            return sorted(o)
        if hasattr(o, "__dict__"):
            return o.__dict__
        return str(o)
    return json.dumps(result, default=enc, indent=2)

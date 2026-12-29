"""Command line: python -m trailcost routes | monthly | audit"""
from __future__ import annotations

import argparse
import sys

from .routes import DEFAULT_EVENT_BYTES, load_prices, monthly, routes


def money(v) -> str:
    return "      -" if v is None else f"${v:>9,.2f}"


def cmd_routes(args) -> int:
    prices = load_prices(args.prices)
    print(f"Price of 100,000 management events, {prices['region']}, {args.event_bytes:,} bytes per event\n")
    for r in routes(prices, args.event_bytes):
        print(f"  ${r.per_100k:>6.3f}  {r.label:<42} {r.note}")
    return 0


def cmd_monthly(args) -> int:
    prices = load_prices(args.prices)
    lines = monthly(prices, args.events, args.event_bytes, extra_copies=args.extra_copies,
                    cwl_trails=args.cwl_trails, direct_cwl=args.direct_cwl,
                    insight_types=args.insight_types, data_events_per_month=args.data_events)
    for k, v in lines.items():
        print(f"  {k:<20} {money(v)}")
    return 0


def cmd_audit(args) -> int:
    import boto3  # only the audit needs AWS

    from . import audit

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    prices = load_prices(args.prices)
    result = audit.run(session, prices, regions=args.regions, hours=args.sample_hours, max_pages=args.max_pages,
                       sample_regions=[] if args.no_sample else None)
    show = (lambda s: s) if args.show_ids else audit.redact
    if args.json:
        print(show(audit.to_json(result)))
        return 0

    print(show(f"Regions checked: {len(result['regions'])}   Trails found: {len(result['trails'])}\n"))
    for t in result["trails"]:
        kind = "organization" if t.organization else "account"
        reach = "all Regions" if t.multi_region else t.home_region
        rw = "+".join(x for x, on in (("read", t.scope.management_read), ("write", t.scope.management_write)) if on)
        print(show(f"  {t.name:<28} {kind:<12} {reach:<14} management: {rw or 'none':<10} "
                   f"data selectors: {len(t.scope.data_selectors)}  log group: {'yes' if t.log_group_arn else 'no'}"))
    print()
    for region, s in result["samples"].items():
        if not s.events:
            continue
        top = sorted(s.by_source.items(), key=lambda kv: -kv[1])[:3]
        cut = " (page cap reached, newest stretch only)" if s.truncated else ""
        print(f"  {region}: {s.events:,} management events in {s.span_hours:.1f} h{cut}, "
              f"about {s.per_month:,.0f} a month, {s.avg_bytes:,.0f} bytes each, {s.read_share:.0%} read-only")
        print("     busiest sources: " + ", ".join(f"{k} {v / s.events:.0%}" for k, v in top))
    print()
    if not result["findings"]:
        print("No paid copies and no unfiltered data events found.")
        return 0
    total = 0.0
    for f in result["findings"]:
        total += f["monthly_usd"] or 0
        print(show(f"[{f['severity'].upper():<6}] {money(f['monthly_usd'])}/mo  {f['region']:<14} {f['title']}"))
        print(show(f"           {f['detail']}"))
    print(f"\nEstimated avoidable or reviewable spend: ${total:,.2f} a month (list prices, {prices['region']}).")
    return 1 if any(f["severity"] == "high" for f in result["findings"]) else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="trailcost", description=__doc__)
    p.add_argument("--prices", help="path to prices.json (default: the file in this repository)")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("routes", help="price of 100,000 events on each route")
    r.add_argument("--event-bytes", type=int, default=DEFAULT_EVENT_BYTES)
    r.set_defaults(fn=cmd_routes)

    m = sub.add_parser("monthly", help="monthly bill for a given volume and setup")
    m.add_argument("--events", type=float, required=True, help="management events a month")
    m.add_argument("--event-bytes", type=int, default=DEFAULT_EVENT_BYTES)
    m.add_argument("--extra-copies", type=int, default=0, help="trails beyond the first that record the same events")
    m.add_argument("--cwl-trails", type=int, default=0, help="trails that also deliver to a log group")
    m.add_argument("--direct-cwl", action="store_true", help="direct integration to CloudWatch Logs is on")
    m.add_argument("--insight-types", type=int, default=0)
    m.add_argument("--data-events", type=float, default=0.0, help="data events a month")
    m.set_defaults(fn=cmd_monthly)

    a = sub.add_parser("audit", help="read-only audit of the trails in an account")
    a.add_argument("--profile")
    a.add_argument("--region", default="us-east-1", help="Region used to list enabled Regions")
    a.add_argument("--regions", nargs="+", help="check only these Regions")
    a.add_argument("--sample-hours", type=float, default=24)
    a.add_argument("--max-pages", type=int, default=40, help="LookupEvents pages per Region (50 events each)")
    a.add_argument("--no-sample", action="store_true", help="skip the Event history sample")
    a.add_argument("--json", action="store_true")
    a.add_argument("--show-ids", action="store_true", help="print real account ids instead of 123456789012")
    a.set_defaults(fn=cmd_audit)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

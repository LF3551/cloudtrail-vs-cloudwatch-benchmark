"""Make one marked API call a minute and time when each route out of CloudTrail shows it.

Routes timed: EventBridge rule to SQS, trail to a CloudWatch Logs group, direct delivery to
CloudWatch Logs (no trail), trail to S3, and Event history (LookupEvents).
Writes one JSON file with a row per marker and prints the median, fastest and slowest per route.
"""
import argparse
import gzip
import json
import statistics
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from common import DIRECT_GROUP, MARKER, QUEUE, REGION, TRAIL_GROUP, account, bucket_name, session

ROUTES = ("eventbridge", "trail_logs", "direct_logs", "history", "s3")


def clock_offset(sess):
    """Local clock minus AWS clock, in seconds, from the Date header of one response."""
    before = time.time()
    resp = sess.client("sts").get_caller_identity()
    after = time.time()
    server = parsedate_to_datetime(resp["ResponseMetadata"]["HTTPHeaders"]["date"]).timestamp()
    return (before + after) / 2 - server


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile")
    ap.add_argument("--calls", type=int, default=20)
    ap.add_argument("--gap", type=float, default=47, help="seconds between calls; not a divisor of 300")
    ap.add_argument("--wait", type=float, default=1200, help="seconds to keep polling after the last call")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    sess = session(args.profile)
    acct, bucket = account(sess), bucket_name(sess)
    sns, sqs, logs = sess.client("sns"), sess.client("sqs"), sess.client("logs")
    ct, s3 = sess.client("cloudtrail"), sess.client("s3")
    queue_url = sqs.get_queue_url(QueueName=QUEUE)["QueueUrl"]
    run = datetime.now(timezone.utc).strftime("%H%M%S")
    offset = clock_offset(sess)
    print(f"local clock minus AWS clock: {offset:+.2f} s (Date header has 1 s resolution)")

    rows = {}  # marker name -> {"t0": epoch, route: epoch}
    seen_objects = {}
    sizes = {"s3_objects": 0, "s3_gzip_bytes": 0, "s3_json_bytes": 0, "s3_records": 0,
             "logs_events": 0, "logs_message_bytes": 0}
    started = time.time()
    next_call, made, last_call = started, 0, None

    def poll():
        # EventBridge -> SQS: SentTimestamp is set by SQS in milliseconds.
        while True:
            msgs = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=0,
                                       MessageSystemAttributeNames=["SentTimestamp"]).get("Messages", [])
            if not msgs:
                break
            for m in msgs:
                name = (json.loads(m["Body"]).get("detail", {}).get("requestParameters") or {}).get("name")
                if name in rows:
                    rows[name].setdefault("eventbridge", int(m["Attributes"]["SentTimestamp"]) / 1000)
                sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        # CloudWatch Logs: ingestionTime is set by the service in milliseconds.
        for route, group in (("trail_logs", TRAIL_GROUP), ("direct_logs", DIRECT_GROUP)):
            try:
                pages = logs.get_paginator("filter_log_events").paginate(
                    logGroupName=group, filterPattern=f'"{MARKER}-{run}-"', startTime=int(started * 1000))
                for page in pages:
                    for ev in page["events"]:
                        name = (json.loads(ev["message"]).get("requestParameters") or {}).get("name")
                        if name in rows and route not in rows[name]:
                            rows[name][route] = ev["ingestionTime"] / 1000
                            if route == "trail_logs":
                                sizes["logs_events"] += 1
                                sizes["logs_message_bytes"] += len(ev["message"].encode())
            except logs.exceptions.ResourceNotFoundException:
                pass
        # Event history: no server-side arrival time, so this is "first seen by a poll".
        resp = ct.lookup_events(LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "CreateTopic"}],
                                StartTime=datetime.fromtimestamp(started - 5, timezone.utc), MaxResults=50)
        now = time.time()
        for ev in resp.get("Events", []):
            name = (json.loads(ev["CloudTrailEvent"]).get("requestParameters") or {}).get("name")
            if name in rows:
                rows[name].setdefault("history", now)
        # S3: LastModified of the object that carries the event, 1 s resolution.
        day = datetime.now(timezone.utc).strftime("%Y/%m/%d")
        listing = s3.list_objects_v2(Bucket=bucket, Prefix=f"AWSLogs/{acct}/CloudTrail/{REGION}/{day}/")
        for obj in listing.get("Contents", []):
            if obj["Key"] in seen_objects:
                continue
            seen_objects[obj["Key"]] = True
            body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            raw = gzip.decompress(body)
            records = json.loads(raw)["Records"]
            sizes["s3_objects"] += 1
            sizes["s3_gzip_bytes"] += len(body)
            sizes["s3_json_bytes"] += len(raw)
            sizes["s3_records"] += len(records)
            for rec in records:
                name = (rec.get("requestParameters") or {}).get("name")
                if name in rows:
                    rows[name].setdefault("s3", obj["LastModified"].timestamp())

    while True:
        now = time.time()
        if made < args.calls and now >= next_call:
            name = f"{MARKER}-{run}-{made:02d}"
            sns.create_topic(Name=name)
            rows[name] = {"t0": time.time() - offset}
            made += 1
            last_call = time.time()
            next_call += args.gap
            print(f"call {made}/{args.calls}", flush=True)
        poll()
        complete = made == args.calls and all(all(r in row for r in ROUTES) for row in rows.values())
        if complete or (made == args.calls and time.time() - last_call > args.wait):
            break
        time.sleep(4)

    for name in rows:
        sns.delete_topic(TopicArn=f"arn:aws:sns:{REGION}:{acct}:{name}")

    result = {"region": REGION, "calls": args.calls, "gap_seconds": args.gap, "clock_offset": round(offset, 2),
              "sizes": sizes, "rows": [
                  {"n": i, **{r: round(row[r] - row["t0"], 2) for r in ROUTES if r in row}}
                  for i, row in enumerate(rows.values())]}
    with open(args.out, "w") as fh:
        json.dump(result, fh, indent=2)

    print(f"\n{'route':<14}{'seen':>6}{'median':>9}{'fastest':>9}{'slowest':>9}   seconds after the API call")
    for r in ROUTES:
        vals = [row[r] for row in result["rows"] if r in row]
        if vals:
            print(f"{r:<14}{len(vals):>6}{statistics.median(vals):>9.1f}{min(vals):>9.1f}{max(vals):>9.1f}")
        else:
            print(f"{r:<14}{0:>6}")


if __name__ == "__main__":
    main()

# cloudtrail-vs-cloudwatch-benchmark

Scripts behind the article
[CloudTrail vs CloudWatch: The Same 100,000 Events Cost $0, $0.07 or $2.00](https://www.alekseialeinikov.com/en/blog/topics/security/cloudtrail-vs-cloudwatch-difference-cost-speed).

Three things live here:

| Part | What it does | Touches AWS |
| --- | --- | --- |
| `trailcost routes` / `trailcost monthly` | Prices the same CloudTrail events on every route out of CloudTrail | no |
| `trailcost audit` | Finds trails that pay for a second copy, unfiltered data events and log groups that never expire | read-only |
| `lab/` | Times how fast each route shows one API call | creates and deletes a small lab |

## Install

```bash
git clone https://github.com/LF3551/cloudtrail-vs-cloudwatch-benchmark
cd cloudtrail-vs-cloudwatch-benchmark
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

If your profile signs in with `aws login`, also run `.venv/bin/pip install "botocore[crt]"`.

## Price a route

```bash
.venv/bin/python -m trailcost routes
```

```text
Price of 100,000 management events, us-east-1, 1,500 bytes per event

  $ 0.000  Event history (90 days)                    on by default, no setup
  $ 0.000  EventBridge rule on the default bus        per rule match, no archive
  $ 0.000  First trail to S3                          first copy in each Region is free; S3 storage extra
  $ 0.070  First trail, also sent to a log group      CloudWatch Logs ingestion, Standard class
  $ 0.105  Direct integration to CloudWatch Logs      CloudTrail delivery plus CloudWatch ingestion, no trail
  $ 0.105  CloudTrail Lake, one-year option           closed to new customers since May 31, 2026
  $ 0.400  GuardDuty analysis                         its own stream; no trail needed
  $ 2.000  Second trail (additional copy)             every further copy of the same events
```

Per-event routes do not care about event size. Per-GB routes do: pass `--event-bytes` with the average
the audit reports for your account.

```bash
.venv/bin/python -m trailcost monthly --events 10000000 --extra-copies 1 --cwl-trails 1
```

Prices are in `prices.json` (us-east-1 list prices with their sources and the date they were read).
Edit that file for another Region.

## Audit an account

```bash
.venv/bin/python -m trailcost audit --profile your-profile
```

The audit only calls `Describe*`, `Get*`, `List*` and `LookupEvents`. It needs these permissions:

```text
cloudtrail:DescribeTrails        cloudtrail:GetEventSelectors   cloudtrail:GetTrailStatus
cloudtrail:GetInsightSelectors   cloudtrail:LookupEvents        logs:DescribeLogGroups
ec2:DescribeRegions
```

What it reports:

- **duplicate-management-copy**: more than one trail records the same management events in a Region.
  The first copy is free, each further copy costs $2.00 per 100,000 events.
- **kms-on-paid-copy**: two or more trails record AWS KMS events. KMS is often most of the volume.
- **broad-data-events**: a selector records every data event of a resource type with no filter.
- **cloudwatch-delivery**: a trail also delivers to a log group; flagged higher when retention never expires.
- **insights-enabled** and **trail-not-logging**: for review.

Volume is estimated from Event history: the audit pages through `LookupEvents` (free, two calls a second)
and extrapolates from the stretch it covered. `--max-pages` sets how far it reads; `--no-sample` skips it.
Data event volume is not in Event history, so those findings carry no dollar figure: read the
`DataEventsRecorded` usage type in the bill.

Account ids are printed as `123456789012` unless you pass `--show-ids`. Exit code is 1 when a
high-severity finding exists, so the audit can run in CI.

## Time the routes

The lab makes one marked `sns:CreateTopic` call every 47 seconds and records when it shows up through an
EventBridge rule, in a CloudWatch log group fed by a trail, in S3, and in Event history.

```bash
cd lab
../.venv/bin/python setup.py --profile your-profile
../.venv/bin/python race.py --profile your-profile --calls 20 --out /tmp/race.json
../.venv/bin/python teardown.py --profile your-profile
```

It runs in us-east-1 and creates a single-Region trail, an S3 bucket, a log group with one-day retention,
an IAM role, an EventBridge rule and an SQS queue, all prefixed `ctcw-bench`. If the account already has a
trail, the lab trail is a second copy of write management events and costs $2.00 per 100,000 of them: a
fraction of a cent in a quiet account. `teardown.py` deletes everything and lists what is left.

`setup.py --direct` also creates a telemetry rule that sends CloudTrail events to CloudWatch Logs without a
trail, so the race can time that route too. Telemetry rules need telemetry evaluation, an account-level
setting; the script turns it on if it is off, and `teardown.py --stop-evaluation` turns it off again.

## Tests

```bash
.venv/bin/python -m pytest
```

## License

MIT, see `LICENSE`. To cite, see `CITATION.cff`.

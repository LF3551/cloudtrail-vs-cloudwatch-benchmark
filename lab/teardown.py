"""Delete everything setup.py created, then list what is left with the lab prefix."""
import argparse

from common import (DIRECT_GROUP, MARKER, PREFIX, QUEUE, REGION, ROLE, RULE, TELEMETRY_RULE, TRAIL, TRAIL_GROUP,
                    account, bucket_name, session)


def attempt(label, fn):
    try:
        fn()
        print("deleted ", label)
    except Exception as exc:  # already gone is fine
        print("skipped ", label, "-", type(exc).__name__)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile")
    ap.add_argument("--stop-evaluation", action="store_true",
                    help="also turn telemetry evaluation off (only if setup.py --direct turned it on)")
    args = ap.parse_args()
    sess = session(args.profile)
    acct, bucket = account(sess), bucket_name(sess)
    s3, logs, iam = sess.resource("s3"), sess.client("logs"), sess.client("iam")
    ct, events, sqs, sns = sess.client("cloudtrail"), sess.client("events"), sess.client("sqs"), sess.client("sns")
    obs = sess.client("observabilityadmin")

    attempt("telemetry rule", lambda: obs.delete_telemetry_rule(RuleIdentifier=TELEMETRY_RULE))
    attempt("trail", lambda: ct.delete_trail(Name=TRAIL))
    attempt("rule targets", lambda: events.remove_targets(Rule=RULE, Ids=["queue"]))
    attempt("rule", lambda: events.delete_rule(Name=RULE))
    attempt("queue", lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=QUEUE)["QueueUrl"]))
    for group in (TRAIL_GROUP, DIRECT_GROUP):
        attempt(f"log group {group}", lambda g=group: logs.delete_log_group(logGroupName=g))
    attempt("role policy", lambda: iam.delete_role_policy(RoleName=ROLE, PolicyName="deliver"))
    attempt("role", lambda: iam.delete_role(RoleName=ROLE))
    attempt("bucket objects", lambda: s3.Bucket(bucket).objects.all().delete())
    attempt("bucket", lambda: s3.Bucket(bucket).delete())
    for page in sns.get_paginator("list_topics").paginate():
        for t in page["Topics"]:
            if f":{MARKER}-" in t["TopicArn"]:
                attempt("marker topic", lambda a=t["TopicArn"]: sns.delete_topic(TopicArn=a))

    if args.stop_evaluation:
        attempt("telemetry evaluation (stopped)", obs.stop_telemetry_evaluation)

    print("\nLeft over with the lab prefix:")
    left = []
    left += [t["Name"] for t in ct.describe_trails()["trailList"] if t["Name"].startswith(PREFIX)]
    left += [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=f"/{PREFIX}")["logGroups"]]
    left += [b.name for b in s3.buckets.all() if b.name.startswith(PREFIX)]
    left += [r["Name"] for r in events.list_rules(NamePrefix=PREFIX)["Rules"]]
    left += sqs.list_queues(QueueNamePrefix=PREFIX).get("QueueUrls", [])
    left += [r["RoleName"] for r in iam.list_roles()["Roles"] if r["RoleName"].startswith(PREFIX)]
    print("  nothing" if not left else "\n".join("  " + x.replace(acct, "123456789012") for x in left))


if __name__ == "__main__":
    main()

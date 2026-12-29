"""Shared names for the latency lab. Everything it creates starts with ctcw-bench."""
import boto3

REGION = "us-east-1"
PREFIX = "ctcw-bench"
TRAIL = f"{PREFIX}-trail"
TRAIL_GROUP = f"/{PREFIX}/trail"
DIRECT_GROUP = f"/{PREFIX}/direct"
ROLE = f"{PREFIX}-cloudtrail-to-logs"
RULE = f"{PREFIX}-create-topic"
QUEUE = f"{PREFIX}-events"
TELEMETRY_RULE = f"{PREFIX}-direct"
MARKER = f"{PREFIX}-m"


def session(profile=None):
    return boto3.Session(profile_name=profile, region_name=REGION)


def account(sess):
    return sess.client("sts").get_caller_identity()["Account"]


def bucket_name(sess):
    return f"{PREFIX}-{account(sess)}-{REGION}"

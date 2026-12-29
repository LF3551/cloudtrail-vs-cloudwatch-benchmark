"""Create the lab: a second trail to S3 and to a log group, an EventBridge rule to SQS,
and (optionally) direct delivery of CloudTrail events to CloudWatch Logs without a trail.

Cost: the trail is a second copy of write management events ($2.00 per 100,000);
a test account produces a few hundred an hour. Run teardown.py when done.
"""
import argparse
import json
import time

from common import (DIRECT_GROUP, PREFIX, QUEUE, REGION, ROLE, RULE, TELEMETRY_RULE, TRAIL, TRAIL_GROUP, account,
                    bucket_name, session)

WRITE_MANAGEMENT = [{
    "Name": "write management events",
    "FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Management"]},
        {"Field": "readOnly", "Equals": ["false"]},
    ],
}]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile")
    ap.add_argument("--direct", action="store_true", help="also enable direct delivery to CloudWatch Logs")
    args = ap.parse_args()
    sess = session(args.profile)
    acct, bucket = account(sess), bucket_name(sess)
    s3, logs, iam = sess.client("s3"), sess.client("logs"), sess.client("iam")
    ct, events, sqs = sess.client("cloudtrail"), sess.client("events"), sess.client("sqs")
    trail_arn = f"arn:aws:cloudtrail:{REGION}:{acct}:trail/{TRAIL}"

    s3.create_bucket(Bucket=bucket)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:GetBucketAcl",
         "Resource": f"arn:aws:s3:::{bucket}", "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}}},
        {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{acct}/*",
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control", "aws:SourceArn": trail_arn}}},
    ]}))

    logs.create_log_group(logGroupName=TRAIL_GROUP)
    logs.put_retention_policy(logGroupName=TRAIL_GROUP, retentionInDays=1)
    group_arn = f"arn:aws:logs:{REGION}:{acct}:log-group:{TRAIL_GROUP}:*"
    iam.create_role(RoleName=ROLE, AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=ROLE, PolicyName="deliver", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                                                "Resource": group_arn}]}))
    for attempt in range(12):  # the new role takes a few seconds to become usable
        try:
            ct.create_trail(Name=TRAIL, S3BucketName=bucket, IsMultiRegionTrail=False,
                            IncludeGlobalServiceEvents=False, CloudWatchLogsLogGroupArn=group_arn,
                            CloudWatchLogsRoleArn=f"arn:aws:iam::{acct}:role/{ROLE}")
            break
        except ct.exceptions.InvalidCloudWatchLogsRoleArnException:
            time.sleep(5)
        except ct.exceptions.InvalidCloudWatchLogsLogGroupArnException:
            time.sleep(5)
    ct.put_event_selectors(TrailName=TRAIL, AdvancedEventSelectors=WRITE_MANAGEMENT)
    ct.start_logging(Name=TRAIL)

    queue_url = sqs.create_queue(QueueName=QUEUE)["QueueUrl"]
    queue_arn = f"arn:aws:sqs:{REGION}:{acct}:{QUEUE}"
    rule_arn = events.put_rule(Name=RULE, EventPattern=json.dumps({
        "source": ["aws.sns"], "detail-type": ["AWS API Call via CloudTrail"],
        "detail": {"eventName": ["CreateTopic"]}}))["RuleArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                                                "Action": "sqs:SendMessage", "Resource": queue_arn,
                                                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=RULE, Targets=[{"Id": "queue", "Arn": queue_arn}])

    if args.direct:
        obs = sess.client("observabilityadmin")
        # Telemetry rules need telemetry evaluation to be on for the account.
        if obs.get_telemetry_evaluation_status().get("Status") != "RUNNING":
            obs.start_telemetry_evaluation()
            print("telemetry evaluation started; teardown.py --stop-evaluation turns it off again")
            time.sleep(10)
        resp = obs.create_telemetry_rule(RuleName=TELEMETRY_RULE, Rule={
            "ResourceType": "AWS::CloudTrail", "TelemetryType": "Logs",
            "DestinationConfiguration": {
                "DestinationType": "cloud-watch-logs", "DestinationPattern": DIRECT_GROUP, "RetentionInDays": 1,
                "CloudtrailParameters": {"AdvancedEventSelectors": WRITE_MANAGEMENT}}})
        print("direct delivery rule created:", resp.get("RuleArn", "").replace(acct, "123456789012"))
    print(f"{PREFIX} lab is up in {REGION}")


if __name__ == "__main__":
    main()

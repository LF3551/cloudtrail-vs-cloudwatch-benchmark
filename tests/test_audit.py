from datetime import datetime, timedelta, timezone

from trailcost.audit import (Sample, Trail, TrailScope, findings_for, parse_selectors, redact, sample_events)
from trailcost.routes import load_prices

PRICES = load_prices()


def trail(name, *, multi=False, home="us-east-1", read=True, write=True, exclude=(), log_group=None,
          org=False, data=(), logging=True, insights=()):
    return Trail(arn=f"arn:aws:cloudtrail:{home}:123456789012:trail/{name}", name=name, home_region=home,
                 multi_region=multi, organization=org, log_group_arn=log_group,
                 scope=TrailScope(management_read=read, management_write=write, excluded_sources=set(exclude),
                                  data_selectors=list(data)),
                 logging=logging, insight_types=list(insights))


def sample(events=10_000, read=0.5, kms=0.0, hours=7.3, size=1500):
    return Sample(region="us-east-1", events=events, bytes=events * size, read_only=int(events * read),
                  by_source={"kms.amazonaws.com": int(events * kms)}, span_hours=hours)


def ids(findings):
    return [f["id"] for f in findings]


def test_basic_selector_read_write_and_kms_exclusion():
    scope = parse_selectors({"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True,
                                                 "ExcludeManagementEventSources": ["kms.amazonaws.com"]}]})
    assert (scope.management_read, scope.management_write) == (False, True)
    assert scope.excluded_sources == {"kms.amazonaws.com"}


def test_basic_selector_all_s3_objects_is_unfiltered():
    scope = parse_selectors({"EventSelectors": [{"IncludeManagementEvents": False, "DataResources": [
        {"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]})
    assert scope.data_selectors == [{"type": "AWS::S3::Object", "filtered": False}]
    assert not scope.management_write


def test_advanced_selector_management_and_filtered_data():
    scope = parse_selectors({"AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["false"]},
                            {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]}]},
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                            {"Field": "eventName", "Equals": ["DeleteObject"]}]},
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::Lambda::Function"]}]}]})
    assert (scope.management_read, scope.management_write) == (False, True)
    assert scope.excluded_sources == {"kms.amazonaws.com"}
    assert scope.data_selectors == [{"type": "AWS::S3::Object", "filtered": True},
                                    {"type": "AWS::Lambda::Function", "filtered": False}]


def test_one_trail_has_no_findings():
    assert findings_for([trail("only", multi=True)], ["us-east-1", "eu-central-1"], {}, PRICES) == []


def test_multi_region_plus_single_region_is_a_paid_copy_only_where_they_overlap():
    trails = [trail("org", multi=True, org=True), trail("local", home="eu-central-1")]
    found = findings_for(trails, ["us-east-1", "eu-central-1"], {}, PRICES)
    assert [(f["id"], f["region"]) for f in found] == [("duplicate-management-copy", "eu-central-1"),
                                                      ("kms-on-paid-copy", "eu-central-1")]


def test_read_only_and_write_only_trails_do_not_overlap():
    trails = [trail("reads", write=False), trail("writes", read=False)]
    assert findings_for(trails, ["us-east-1"], {}, PRICES) == []


def test_paid_copy_price_from_the_sample():
    # 10,000 events in 7.3 hours is 1,000,000 a month; one extra full copy costs $20.
    found = findings_for([trail("a"), trail("b")], ["us-east-1"], {"us-east-1": sample()}, PRICES)
    assert round(found[0]["monthly_usd"], 2) == 20.00


def test_write_only_second_trail_pays_only_for_writes():
    found = findings_for([trail("a"), trail("b", read=False)], ["us-east-1"],
                         {"us-east-1": sample(read=0.9)}, PRICES)
    assert ids(found) == ["duplicate-management-copy"]
    assert round(found[0]["monthly_usd"], 2) == 2.00


def test_excluding_kms_on_the_second_trail_removes_its_share_of_the_bill():
    s = {"us-east-1": sample(read=0.9, kms=0.8)}
    loud = findings_for([trail("a"), trail("b")], ["us-east-1"], s, PRICES)
    quiet = findings_for([trail("a"), trail("b", exclude=["kms.amazonaws.com"])], ["us-east-1"], s, PRICES)
    assert round(loud[0]["monthly_usd"], 2) == 20.00
    assert round(quiet[0]["monthly_usd"], 2) == 4.00
    assert "kms-on-paid-copy" in ids(loud) and "kms-on-paid-copy" not in ids(quiet)


def test_stopped_trail_is_not_a_paid_copy():
    found = findings_for([trail("a"), trail("b", logging=False)], ["us-east-1"], {}, PRICES)
    assert ids(found) == ["trail-not-logging"]


def test_unfiltered_data_events_and_log_group_without_retention():
    t = trail("a", log_group="arn:aws:logs:us-east-1:123456789012:log-group:trail:*",
              data=[{"type": "AWS::S3::Object", "filtered": False}])
    found = findings_for([t], ["us-east-1"], {"us-east-1": sample()}, PRICES,
                         {t.arn: {"name": "trail", "retention_days": None}})
    assert ids(found) == ["broad-data-events", "cloudwatch-delivery"]
    assert found[1]["severity"] == "medium" and "never expires" in found[1]["detail"]
    # 1,000,000 events of 1,500 bytes is 1.397 GB at $0.50.
    assert round(found[1]["monthly_usd"], 2) == 0.70


def test_redact_replaces_account_ids():
    assert redact("arn:aws:iam::987654321098:root") == "arn:aws:iam::123456789012:root"


class FakeCloudTrail:
    def __init__(self, pages):
        self.pages, self.calls = pages, 0

    def lookup_events(self, **kwargs):
        page = self.pages[self.calls]
        self.calls += 1
        return page


class FakeSession:
    def __init__(self, client):
        self._client = client

    def client(self, name, region_name=None):
        return self._client


def test_sample_extrapolates_from_the_stretch_it_actually_covered():
    now = datetime(2026, 12, 29, 12, tzinfo=timezone.utc)
    ev = lambda minutes, ro: {"CloudTrailEvent": "x" * 1000, "ReadOnly": ro, "EventSource": "sts.amazonaws.com",
                              "EventTime": now - timedelta(minutes=minutes)}
    pages = [{"Events": [ev(10, "true"), ev(20, "false")], "NextToken": "t"},
             {"Events": [ev(30, "true"), ev(60, "true")], "NextToken": "t"}]
    s = sample_events(FakeSession(FakeCloudTrail(pages)), "us-east-1", hours=24, max_pages=2, pause=0, now=now)
    assert s.truncated and s.events == 4 and s.avg_bytes == 1000
    assert round(s.span_hours, 2) == 1.0 and round(s.per_month) == 2920
    assert s.read_share == 0.75

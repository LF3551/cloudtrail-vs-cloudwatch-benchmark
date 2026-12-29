from trailcost.routes import gb_for, load_prices, monthly, routes

PRICES = load_prices()


def by_key(event_bytes=1500):
    return {r.key: r for r in routes(PRICES, event_bytes)}


def test_second_trail_is_the_most_expensive_route():
    r = routes(PRICES)
    assert r[-1].key == "trail_extra"
    assert r[-1].per_100k == 2.0


def test_log_group_ingestion_of_100k_events_is_seven_cents():
    assert round(by_key()["trail_to_cwl"].per_100k, 3) == 0.070


def test_direct_integration_adds_the_cloudtrail_delivery_charge():
    k = by_key()
    assert round(k["direct_cwl"].per_100k, 3) == 0.105
    assert k["direct_cwl"].per_100k > k["trail_to_cwl"].per_100k


def test_per_gb_routes_scale_with_event_size_and_per_event_routes_do_not():
    small, large = by_key(1500), by_key(6000)
    assert round(large["trail_to_cwl"].per_100k / small["trail_to_cwl"].per_100k, 6) == 4
    assert large["trail_extra"].per_100k == small["trail_extra"].per_100k


def test_monthly_bill_for_ten_million_events_with_one_extra_copy():
    lines = monthly(PRICES, 10_000_000, 1500, extra_copies=1, cwl_trails=1)
    assert lines["additional_copies"] == 200.0
    assert round(lines["cloudwatch_ingest"], 2) == 6.98
    assert round(lines["total"], 2) == 206.98


def test_gb_uses_binary_gigabytes():
    assert gb_for(1024**3, 1) == 1.0

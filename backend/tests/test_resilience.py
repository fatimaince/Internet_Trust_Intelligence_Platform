from modules.infrastructure.collectors.resilience import MinIntervalLimiter, TtlCache, retry_call


class Boom(Exception):
    pass


def test_retry_succeeds_after_failures_with_backoff():
    sleeps, state = [], {"n": 0}
    def fn():
        state["n"] += 1
        if state["n"] < 3:
            raise Boom()
        return "ok"
    assert retry_call(fn, attempts=3, base_delay=0.5, retry_on=(Boom,), sleep=sleeps.append) == "ok"
    assert sleeps == [0.5, 1.0]


def test_retry_exhausted_raises_last():
    state = {"n": 0}
    def fn():
        state["n"] += 1
        raise Boom()
    try:
        retry_call(fn, attempts=3, retry_on=(Boom,), sleep=lambda _: None)
        raised = False
    except Boom:
        raised = True
    assert raised and state["n"] == 3


def test_non_retryable_propagates_immediately():
    state = {"n": 0}
    def fn():
        state["n"] += 1
        raise KeyError("x")
    try:
        retry_call(fn, attempts=3, retry_on=(Boom,), sleep=lambda _: None)
    except KeyError:
        pass
    assert state["n"] == 1


def test_limiter_spaces_calls():
    sleeps = []
    lim = MinIntervalLimiter(1.0, clock=lambda: 0.0, sleep=sleeps.append)
    lim.wait(); lim.wait(); lim.wait()
    assert sleeps == [1.0, 2.0]


def test_ttl_cache_expiry():
    t = {"now": 0.0}
    c = TtlCache(clock=lambda: t["now"])
    c.set("k", "v", 10)
    assert c.get("k") == "v"
    t["now"] = 10.0
    assert c.get("k") is None
    c.set("z", "v", 0)               # ttl 0 -> saklanmaz
    assert c.get("z") is None

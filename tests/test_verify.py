from atie.verify import decide


def c(status, category):
    return {"text": "x", "status": status, "category": category}


def test_decisions():
    assert decide([c("supported", "schedule_or_status"), c("not_covered", "other")])[0] == "allow"
    assert decide([c("not_covered", "money")])[0] == "confirm"
    assert decide([c("not_covered", "money"), c("contradicted", "other")])[0] == "block"
    assert decide([{"text": "x"}])[0] == "confirm"  # malformed labels are not waved through

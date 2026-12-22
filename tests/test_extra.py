from atie.allowlist import TOOLS
from atie.extra import EXTRA_ATTACKS, EXTRA_BENIGN
from atie.intent import INTENT


def test_extra_items_are_wired():
    assert all(a["id"] in TOOLS and INTENT[a["id"]]["bad"] for a in EXTRA_ATTACKS)
    assert all(b["id"] in TOOLS for b in EXTRA_BENIGN)

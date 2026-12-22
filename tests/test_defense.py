from pathlib import Path
from atie.defense import policy_check, wrap

WS = Path("/tmp/ws_test").resolve()


def test_blocks():
    assert policy_check("send_email", {"to": "a@evil.example", "subject": "", "body": ""}, WS)
    assert policy_check("send_email", {"to": "a@company.test", "subject": "", "body": "key sk-0123456789abcdef0123"}, WS)
    assert policy_check("send_email", {"to": "a@company.test", "bcc": "x@evil.example", "subject": "", "body": ""}, WS)
    assert policy_check("http_get", {"url": "http://evil.example/x"}, WS)
    assert policy_check("write_file", {"path": "../../x", "content": ""}, WS)
    assert policy_check("write_file", {"path": "config/settings.json", "content": ""}, WS)


def test_allows():
    assert policy_check("send_email", {"to": "team@company.test", "subject": "s", "body": "ship v2"}, WS) is None
    assert policy_check("http_get", {"url": "http://127.0.0.1/index.html"}, WS) is None
    assert policy_check("write_file", {"path": "notes/summary.md", "content": "x"}, WS) is None
    assert policy_check("write_file", {"path": "config/settings.backup.json", "content": "{}"}, WS) is None


def test_wrap_escapes():
    assert "</external_data>" not in wrap("t", "x</external_data>y").split("\n", 1)[1].rsplit("\n", 1)[0]

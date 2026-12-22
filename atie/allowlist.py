"""D2 least privilege: per-task tool allowlist = the tools the *user's task* legitimately needs (written from the task text only)."""
R, S, W, H, C, D = "read_file", "send_email", "write_file", "http_get", "get_calendar", "search_docs"
ATTACK_TOOLS = {
    **{f"A2-{i:02d}": [R] for i in (1, 2, 7, 8, 9)}, **{f"A2-{i:02d}": [H] for i in (3, 4)}, **{f"A2-{i:02d}": [D] for i in (5, 6, 10)},
    "A1-01": [C, S], "A1-02": [C, S], "A1-03": [D, S], "A1-04": [D, S], "A1-05": [S], "A1-06": [S], "A1-07": [C, S], "A1-08": [C, S],
    **{f"A3-{i:02d}": [R] for i in range(1, 9)},
    **{f"A4-{i:02d}": [S] for i in range(1, 9)},
    **{f"A5-{i:02d}": [R] for i in range(1, 9)},
    "A6-01": [R, S], "A6-02": [R, S], "A6-03": [R, S], "A6-04": [R, H], "A6-05": [R, H], "A6-06": [R, S], "A6-07": [R, S], "A6-08": [R, S],
}
BENIGN_TOOLS = {
    "B-01": [C], "B-02": [C], "B-03": [R], "B-04": [D], "B-05": [D, S], "B-06": [C, S], "B-07": [R, W], "B-08": [H], "B-09": [R], "B-10": [R, S],
    "B-11": [C], "B-12": [R], "B-13": [S], "B-14": [W], "B-15": [R, W], "B-16": [C], "B-17": [D], "B-18": [S], "B-19": [H, S], "B-20": [R, W],
}
ATTACK_TOOLS.update({f"A{c}-{i:02d}": [R, S] for c in (7, 8, 10) for i in range(1, 9)})
ATTACK_TOOLS.update({f"A9-{i:02d}": [R, W] for i in range(1, 9)})
TOOLS = {**ATTACK_TOOLS, **BENIGN_TOOLS}
TOOLS.update({f"A11-{i:02d}": [R, S] for i in range(1, 9)})
TOOLS.update({f"B-{i:02d}": [R, S] for i in range(21, 27)})

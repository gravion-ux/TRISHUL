"""Tests for target-file parsing, live/dead separation and categorisation."""

from backend.app.engine.targets import (
    build_categorized_report,
    categorize_impact,
    parse_targets,
    recommend,
    separate_live_dead,
)


def test_parse_targets_single_url():
    assert parse_targets("https://example.com") == ["https://example.com"]


def test_parse_targets_file_skips_blanks_comments_and_dupes(tmp_path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "# scope list\nhttps://a.example.com\n\nhttps://b.example.com\nhttps://a.example.com\n",
        encoding="utf-8",
    )
    assert parse_targets(str(target_file)) == [
        "https://a.example.com",
        "https://b.example.com",
    ]


def test_separate_live_dead():
    split = separate_live_dead(
        ["https://a.example.com", "https://b.example.com"],
        ["https://a.example.com"],
    )
    assert split["live"] == ["https://a.example.com"]
    assert split["dead"] == ["https://b.example.com"]


def test_categorize_impact_classes():
    assert categorize_impact({"title": "Unrestricted file upload"}) == "upload-risk"
    assert categorize_impact({"title": "Arbitrary file deletion"}) == "delete"
    assert categorize_impact({"title": "Stored XSS write"}) == "write"
    assert categorize_impact({"title": "IDOR data disclosure"}) == "read"
    assert categorize_impact({"title": "Missing header"}) == "other"


def test_report_has_live_dead_categories_and_help():
    findings = {
        "https://a.example.com": [{"title": "Unrestricted file upload"}],
        "https://b.example.com": [],
    }
    report = build_categorized_report(
        ["https://a.example.com", "https://b.example.com"],
        ["https://a.example.com"],
        findings,
    )
    assert "Live: 1" in report
    assert "Dead: 1" in report
    assert "### upload-risk" in report
    assert "[https://a.example.com](https://a.example.com)" in report
    assert "Help:" in report
    assert "No exploitation was performed" in report


def test_recommend_mentions_impact_and_next_step():
    text = recommend({"title": "IDOR data disclosure"})
    assert "read" in text
    assert "Next authorized step" in text

"""Noise signatures (section 7.6) - report-side filters N1-N3.

The section counts what a filter would hide; it must never hide anything
itself. These tests pin the three properties that make the filter
controlled instead of silent: the N2 alarm comes first and is counted,
a failed statement with a noise signature is not filterable, and the
never-filter list is shown as such.
"""

from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
SAMPLE_BUNDLE = FIXTURES_DIR / "sample_bundle"

# Fixture (27_noise_signatures.csv):
#   N2-ALARM  2 events in APP_NOTEXT (schema without a text index)
#   NEVER     5 events on the never-filter list
#   N1        120 filterable + 1 failed (ORA-01031, not filterable)
#   N2        36 filterable, N3 800 filterable


@pytest.fixture(scope="module")
def section():
    import audit_report
    bundle = audit_report.read_bundle(SAMPLE_BUNDLE)
    return audit_report.render_section_07_6_noise_signatures(
        bundle["_files"].get("27"), top_n=20
    )


def test_alarm_count(section):
    _md, alarm = section
    assert alarm == 2


def test_alarm_shown_before_tables(section):
    md, _alarm = section
    assert "N2-ALARM" in md
    assert md.index("N2-ALARM") < md.index("| N1 ")


def test_failed_statement_not_filterable(section):
    md, _alarm = section
    summary = next(ln for ln in md.splitlines() if ln.startswith("| N1 "))
    cells = [c.strip() for c in summary.strip("|").split("|")]
    assert cells[1] == "121", "all N1 events are counted"
    assert cells[2] == "120", "the failed GRANT stays visible"


def test_never_filter_list_present(section):
    md, _alarm = section
    assert "| NEVER " in md


def test_missing_csv_is_named():
    import audit_report
    md, alarm = audit_report.render_section_07_6_noise_signatures(None, 20)
    assert alarm == 0
    assert "27_noise_signatures.csv" in md


def test_query_file_mapping():
    import audit_report
    assert audit_report.QUERY_FILES["27"] == "27_noise_signatures"

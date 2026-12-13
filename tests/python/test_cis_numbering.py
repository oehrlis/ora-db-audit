"""CIS labels follow the benchmark of the DB version.

CIS 19c v2.0.0 counts the Unified Audit controls 5.1.1-5.1.5, CIS 23ai/26ai
5.1-5.5. Bundles keep the flat key; the report shows the matching label.
"""

import shutil
from pathlib import Path

import audit_report as ar
import pytest

SAMPLE_BUNDLE = Path(__file__).resolve().parent.parent / "fixtures" / "sample_bundle"


@pytest.mark.parametrize("key,numbering,expected", [
    ("5.1", ar.CIS_NUMBERING_19C, "5.1.1"),
    ("5.3", ar.CIS_NUMBERING_19C, "5.1.3"),
    ("5.5", ar.CIS_NUMBERING_19C, "5.1.5"),
    ("5.3", ar.CIS_NUMBERING_FLAT, "5.3"),
    ("4.2", ar.CIS_NUMBERING_19C, "4.2"),
])
def test_cis_label(key, numbering, expected):
    assert ar.cis_label(key, numbering) == expected


def test_cis_range():
    assert ar.cis_range(ar.CIS_NUMBERING_19C) == "5.1.1-5.1.5"
    assert ar.cis_range(ar.CIS_NUMBERING_FLAT) == "5.1-5.5"


def _config(version):
    return {"headers": ["source", "name", "value", "trail"],
            "rows": [["instance", "version", version, ""]]}


@pytest.mark.parametrize("version,expected", [
    ("19.0.0.0.0", ar.CIS_NUMBERING_19C),
    ("21.0.0.0.0", ar.CIS_NUMBERING_19C),
    ("23.4.0.24.05", ar.CIS_NUMBERING_FLAT),
    ("23.0.0.0.0", ar.CIS_NUMBERING_FLAT),
])
def test_detect_cis_numbering(version, expected):
    assert ar.detect_cis_numbering(_config(version)) == expected


def test_detect_cis_numbering_unknown():
    assert ar.detect_cis_numbering(None) is None
    assert ar.detect_cis_numbering(_config("unknown")) is None


def _render(bundle_dir):
    bundle = ar.read_bundle(bundle_dir)
    return ar.render_report(bundle, classifier=ar.HostClassifier({}), top_n=20,
                            include_appendix=False,
                            policy_ddl_map=ar.load_policy_ddl(bundle_dir))


def test_report_uses_flat_labels_on_23ai():
    report = _render(SAMPLE_BUNDLE)
    assert "| 5.3 " in report
    assert "| 5.1.3 " not in report
    assert "CIS 5.3 (ODB_LOC_CRIT_PKG_V2)" in report


def test_report_uses_19c_labels_on_19c(tmp_path):
    bundle_dir = tmp_path / "bundle19c"
    shutil.copytree(SAMPLE_BUNDLE, bundle_dir)
    cfg = bundle_dir / "01_config.csv"
    text = cfg.read_text(encoding="utf-8")
    assert '"version"|"23.4.0.24.05"' in text
    cfg.write_text(text.replace('"version"|"23.4.0.24.05"', '"version"|"19.27.0.0.0"'),
                   encoding="utf-8")
    report = _render(bundle_dir)
    assert "| 5.1.3 " in report
    assert "| 5.3 " not in report
    assert "CIS 5.1.3 (ODB_LOC_CRIT_PKG_V2)" in report


def test_cis_label_column_wins_over_version(tmp_path):
    """sql/17 >= 1.11.0 delivers cis_label from the DB itself."""
    data = {"headers": ["cis_control", "cis_title", "verdict", "custom_policies",
                        "oracle_policies", "cis_label"],
            "rows": [["5.2", "Logon and Logoff", "PASS", "P1", "(none)", "5.1.2"]]}
    ar.CIS_NUMBERING = ar.CIS_NUMBERING_FLAT
    out = ar.render_section_09_cis_coverage(data, inv_data=None)
    assert "| 5.1.2 " in out

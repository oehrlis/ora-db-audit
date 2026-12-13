"""KEEP_MULTILINE: policy DDL is scrubbed as free text, not kept verbatim.

Regression for the finding that the WHEN condition of a policy (hosts, app
users) stayed clear text in the .anon bundle because KEEP_MULTILINE was an
unknown schema type and fell back to KEEP.
"""

import subprocess
import sys
from pathlib import Path

import anonymize_bundle as ab

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOL = REPO_ROOT / "tools" / "anonymize_bundle.py"

WHEN_DDL = (
    "CREATE AUDIT POLICY \"APP_OFFPATH\"\n"
    "  ACTIONS SELECT ON \"SALES\".\"ORDERS\", UPDATE ON \"SYS\".\"AUD$\"\n"
    "  WHEN 'SYS_CONTEXT(''USERENV'', ''HOST'') NOT IN (''apphost01'', ''apphost02'')\n"
    "   AND SYS_CONTEXT(''USERENV'', ''SESSION_USER'') = ''APP_RW'''\n"
    "  EVALUATE PER SESSION;\n"
)


def test_keep_multiline_is_a_valid_schema_type(capsys):
    cols = ab.parse_schema_line("# schema: policy_name=KEEP|policy_ddl=KEEP_MULTILINE")
    assert cols == [("policy_name", "KEEP"), ("policy_ddl", "KEEP_MULTILINE")]
    assert "unknown schema type" not in capsys.readouterr().err


def test_mapped_values_are_replaced_in_text():
    out = ab.anonymise_free_text(WHEN_DDL, {"apphost01": "HOST_001", "APP_RW": "DBUSER_001"})
    assert "apphost01" not in out
    assert "APP_RW" not in out
    assert "''HOST_001''" in out
    assert "''DBUSER_001''" in out


def test_unmapped_literals_are_redacted_structure_stays():
    out = ab.anonymise_free_text(WHEN_DDL, {})
    assert "apphost01" not in out and "apphost02" not in out
    assert "APP_RW" not in out
    assert out.count("''[REDACTED]''") == 3
    # SYS_CONTEXT namespace and attribute stay readable.
    assert "SYS_CONTEXT(''USERENV'', ''HOST'')" in out
    assert "SYS_CONTEXT(''USERENV'', ''SESSION_USER'')" in out
    # The WHEN literal keeps its outer quotes and stays valid SQL quoting.
    assert out.count("WHEN '") == 1
    assert "EVALUATE PER SESSION;" in out


def test_mapping_does_not_hit_inside_longer_tokens():
    out = ab.anonymise_free_text("ON \"SALES\".\"ORDERS_HIST\"", {"ORDERS": "OBJECT_001"})
    assert "ORDERS_HIST" in out


def test_harvest_object_refs_skips_system_schemas_and_literals():
    found = ab.harvest_free_text(WHEN_DDL)
    assert found["SCHEMA"] == {"SALES"}
    assert found["OBJECT"] == {"ORDERS"}


def _write_bundle(bundle):
    bundle.mkdir()
    (bundle / "16_policy_ddl.csv").write_text(
        "# query: policy_ddl\n"
        "# query_id: 16\n"
        "# schema: policy_name=KEEP|policy_ddl=KEEP_MULTILINE\n"
        "policy_name|policy_ddl\n"
        "APP_OFFPATH|" + WHEN_DDL,
        encoding="utf-8",
    )
    (bundle / "08_top_users.csv").write_text(
        "# query: top_users\n"
        "# query_id: 08\n"
        "# schema: dbusername=PSEUDO:DBUSER|events=COUNT\n"
        "dbusername|events\n"
        "APP_RW|42\n",
        encoding="utf-8",
    )


def test_bundle_run_scrubs_policy_ddl(tmp_path):
    bundle = tmp_path / "bundle"
    _write_bundle(bundle)
    result = subprocess.run(
        [sys.executable, str(TOOL), str(bundle), "--yes", "--no-tar"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "unknown schema type" not in result.stderr
    out = (tmp_path / "bundle.anon" / "16_policy_ddl.csv").read_text(encoding="utf-8")
    for real in ("apphost01", "apphost02", "APP_RW", "SALES", "ORDERS"):
        assert real not in out, real
    # Consistent pseudonym across files: APP_RW from 08 is DBUSER_001 here too.
    assert "''DBUSER_001''" in out
    # Oracle system objects stay readable; header and policy name untouched.
    assert '"SYS"."AUD$"' in out
    assert "policy_name|policy_ddl\nAPP_OFFPATH|CREATE AUDIT POLICY" in out

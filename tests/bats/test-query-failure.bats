#!/usr/bin/env bats
# SPDX-License-Identifier: Apache-2.0
# Test suite: a query that fails inside sqlplus must not be reported as done.
# A failed statement still spools the CSV preamble, so the CSV is not empty -
# the collection has to find the ORA-/SP2- line itself. Uses a fake sqlplus
# in PATH, no database required.

SCRIPT="${BATS_TEST_DIRNAME}/../../bin/ora-db-audit.sh"

setup() {
    FAKE_BIN="${BATS_TEST_TMPDIR}/bin"
    OUT_DIR="${BATS_TEST_TMPDIR}/out"
    mkdir -p "${FAKE_BIN}" "${OUT_DIR}"
    # Fake sqlplus: answers the DBSID lookup, writes one CSV per query into
    # ORADBA_LOG and makes 10-top-objects fail with ORA-00904.
    cat > "${FAKE_BIN}/sqlplus" <<'FAKE'
#!/usr/bin/env bash
input="$(cat)"
if [[ "${input}" == *INSTANCE_NAME* ]]; then
    echo "fakesid"
    exit 0
fi
query=""
while IFS= read -r line; do
    [[ "${line}" == @*.sql ]] && query="${line##*/}"
done <<< "${input}"
stem="${query%.sql}"
[[ "${stem}" == "00-setup" || -z "${stem}" ]] && exit 0
csv="${ORADBA_LOG}/${stem//-/_}.csv"
printf '# query: %s\n' "${stem}" > "${csv}"
if [[ "${stem}" == "10-top-objects" ]]; then
    printf 'ORA-00904: "OBJECT_TYPE": invalid identifier\n' >> "${csv}"
else
    printf 'a|b\n1|2\n' >> "${csv}"
fi
FAKE
    chmod +x "${FAKE_BIN}/sqlplus"
}

@test "failed query is reported as FAILED with the ORA line, exit 3" {
    PATH="${FAKE_BIN}:${PATH}" run "${SCRIPT}" --yes --output "${OUT_DIR}"
    [ "${status}" -eq 3 ]
    [[ "${output}" == *"10-top-objects.sql"*"FAILED - ORA-00904"* ]]
    [[ "${output}" == *"bundle incomplete"* ]]
}

@test "other queries are still done and the bundle is written" {
    PATH="${FAKE_BIN}:${PATH}" run "${SCRIPT}" --yes --output "${OUT_DIR}"
    [[ "${output}" == *"27-noise-signatures.sql"*"done"* ]]
    ls "${OUT_DIR}"/ora-db-audit_fakesid_*.tar.gz
}

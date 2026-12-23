#!/bin/bash
# vim: dict=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   runtest.sh of /Functional/pin-trustee/clevis-pin-trustee-basic-attestation
#   Description: Basic attestation of clevis-pin-trustee
#   Author: Adam Prikryl <aprikryl@redhat.com>
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2026 Red Hat, Inc. All rights reserved.
#
#   This copyrighted material is made available to anyone wishing
#   to use, modify, copy, or redistribute it subject to the terms
#   and conditions of the GNU General Public License version 2.
#
#   This program is distributed in the hope that it will be
#   useful, but WITHOUT ANY WARRANTY; without even the implied
#   warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
#   PURPOSE. See the GNU General Public License for more details.
#
#   You should have received a copy of the GNU General Public
#   License along with this program; if not, write to the Free
#   Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
#   Boston, MA 02110-1301, USA.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
. /usr/share/beakerlib/beakerlib.sh || exit 1

HTTP_MODE="${HTTP_MODE:-http}"

TEST_KEY_JSON='{"key_type":"oct","key":"2b442dd5db4478367729ef8bbf2e7480"}'
TEST_KEY_PATH="default/keys/clevis-test-key"
TEST_PLAINTEXT="Hello from clevis-pin-trustee minimal test"

# Second key, stored in the repository but denied by the restrictive
# resource policy in the "Restrictive policy" phase.
RESTRICTED_KEY_JSON='{"key_type":"oct","key":"9a3f7c1e5b824d6f0a1e3c5b7d9f2a4c"}'
RESTRICTED_KEY_PATH="default/keys/restricted-key"
KBS_IMAGE="${KBS_IMAGE:-${TRUSTEE_GUEST_COMPONENTS_KBS_IMAGE:-}}"
KBS_CONTAINER="kbs-clevis-test"

rlJournalStart

    rlPhaseStartSetup "Configure and start KBS for real TEE attestation"
        rlRun 'rlImport "./test-helpers"' || rlDie "cannot import trustee-tests/test-helpers library"
        rlRun "TMP_DIR=\$(mktemp -d)" 0 "Create test temporary directory"

        rlRun "which trustee-attester" 0 "trustee-attester must be available"
        rlRun "which podman" 0 "podman must be available"

        rlRun "ls /dev/sev* /dev/tdx* 2>/dev/null | grep -q ." 0 "TEE device must be present (confidential VM required)"
        rlLog "Real TEE attestation will be used"

        if [[ "$HTTP_MODE" == "https" ]]; then
            HTTPS_CERTS="--cert-file ${PWD}/HttpsCerts/host.crt"
            trusteeGenerateHTTPCerts
        fi

        # PEM certificate CONTENT for the pin configs; computed once
        # here because both test phases build a clevis config.
        if [[ "$HTTP_MODE" == "https" ]]; then
            CERT_VALUE=$(awk '{printf "%s\\n", $0}' "${PWD}/HttpsCerts/host.crt")
        else
            CERT_VALUE=""
        fi

        trusteeGenerateAdminKeys
        trusteeGenerateTeeKey
        trusteeCreateKbsConfig "${HTTP_MODE}"

        # Fill in a profile-matched KBS image when none was provided
        trusteeRequireKbsImage "${KBS_IMAGE}"

        TEST_KEY_URI=$(trusteeResourceUri "${TEST_KEY_PATH}")
        RESTRICTED_KEY_URI=$(trusteeResourceUri "${RESTRICTED_KEY_PATH}")
        rlLog "Resource URI for this profile: ${TEST_KEY_URI}"

        rlRun "mkdir -p '${TRUSTEE_KBS_POLICY_DIR}' '${TRUSTEE_KBS_AS_WORK_DIR}/opa'" 0 "Create KBS policy directories"
        rlRun "printf '%s\n' 'package policy' '' 'default allow = true' > '${TRUSTEE_KBS_RESOURCE_POLICY_FILE}'" 0 "Write KBS resource access policy"
        rlAssertExists "${TRUSTEE_KBS_RESOURCE_POLICY_FILE}" "KBS resource policy file"

        if [[ "${TRUSTEE_KBS_PROFILE}" == "legacy" ]]; then
            rlRun "printf '%s\n' 'package policy' '' 'default allow = true' > '${TRUSTEE_KBS_AS_WORK_DIR}/opa/default.rego'" \
                0 "Write AS attestation policy"
            rlAssertExists "${TRUSTEE_KBS_AS_WORK_DIR}/opa/default.rego" "AS attestation policy file"
        fi

        RESOURCE_FILE=$(trusteeResourceFile "${TEST_KEY_PATH}")
        rlRun "mkdir -p '$(dirname "${RESOURCE_FILE}")'" 0 "Create resource directory"
        rlRun "echo -n '${TEST_KEY_JSON}' > '${RESOURCE_FILE}'" 0 "Write test key resource"
        rlAssertExists "${RESOURCE_FILE}" "Test key resource file"

        RESTRICTED_FILE=$(trusteeResourceFile "${RESTRICTED_KEY_PATH}")
        rlRun "mkdir -p '$(dirname "${RESTRICTED_FILE}")'" 0 "Create restricted resource directory"
        rlRun "echo -n '${RESTRICTED_KEY_JSON}' > '${RESTRICTED_FILE}'" 0 "Write restricted key resource"
        rlAssertExists "${RESTRICTED_FILE}" "Restricted key resource file"

        trusteeStartKbsContainer "${KBS_CONTAINER}" "${KBS_IMAGE}"
    rlPhaseEnd

    rlPhaseStartTest "Log TEE environment and direct attestation"
        rlLog "=== TEE devices ==="
        ls -la /dev/sev* /dev/tdx* 2>&1 | while read -r line; do rlLog "$line"; done
        rlLog "=== TEE-related kernel modules ==="
        lsmod | grep -iE 'sev|tdx|kvm' | while read -r line; do rlLog "$line"; done
        rlLog "=== dmesg TEE/confidential entries ==="
        dmesg 2>/dev/null | grep -iE 'sev|tdx|confidential' | tail -10 | while read -r line; do rlLog "$line"; done
        rlLog "=== trustee-attester version ==="
        trustee-attester --version 2>&1 | while read -r line; do rlLog "$line"; done
        rlLog "=== Direct attestation attempt (diagnostics) ==="
        rlRun "trustee-attester --url '${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}' ${HTTPS_CERTS} \
            get-resource --path '${TEST_KEY_URI}' > '${TMP_DIR}/direct-resource.b64' 2> '${TMP_DIR}/direct-attester.log'" \
            0-255 "Direct get-resource via trustee-attester"
        # The pin does not propagate trustee-attester's stderr, so the
        # fallback message can only be checked here: it must NOT appear
        # in the attester's own log - the round-trip has to go through
        # the hardware TEE attester, not the sample fallback.
        rlAssertNotGrep "Sample Attester" "${TMP_DIR}/direct-attester.log" "" \
            "the sample attester fallback was not used"
    rlPhaseEnd

    # ==================================================================
    #   TEST 1: clevis encrypt + decrypt round-trip
    # ==================================================================
    rlPhaseStartTest "clevis encrypt/decrypt round-trip with trustee pin"
        CLEVIS_CONFIG="{\"servers\":[{\"url\":\"${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}\",\"cert\":\"${CERT_VALUE}\"}],\"path\":\"${TEST_KEY_URI}\"}"
        rlLog "Clevis trustee config: ${CLEVIS_CONFIG}"

        rlRun 'echo -n "${TEST_PLAINTEXT}" | clevis encrypt trustee "${CLEVIS_CONFIG}" > "${TMP_DIR}/encrypted.jwe" 2> "${TMP_DIR}/encrypt.log"' 0 "clevis encrypt trustee"

        if [[ -s "${TMP_DIR}/encrypt.log" ]]; then
            rlLog "=== clevis encrypt stderr ==="
            rlLog "$(cat "${TMP_DIR}/encrypt.log")"
        fi

        rlRun 'clevis decrypt < "${TMP_DIR}/encrypted.jwe" > "${TMP_DIR}/decrypted.txt" 2> "${TMP_DIR}/decrypt.log"' 0 "clevis decrypt"

        DECRYPTED=$(<"${TMP_DIR}/decrypted.txt")
        rlAssertEquals "Decrypted plaintext matches original" "${DECRYPTED}" "${TEST_PLAINTEXT}"
    rlPhaseEnd

    # ==================================================================
    #   TEST 2: restrictive resource policy
    # ==================================================================
    rlPhaseStartTest "Restrictive policy allows only the authorized key"
        # Both KBS generations re-evaluate the resource policy for every
        # resource request (the legacy OPA engine and the v022 kvstorage
        # policy store alike), so overwriting the policy file takes
        # effect immediately - no container restart needed.
        # No upstream sample policy discriminates per resource path
        # (allow_all/deny_all are all-or-nothing), so the restrictive
        # policy is test-local.
        rlRun "printf '%s\n' 'package policy' '' 'default allow = false' '' 'allow {' '    endswith(data[\"resource-path\"], \"${TEST_KEY_PATH}\")' '}' > '${TRUSTEE_KBS_RESOURCE_POLICY_FILE}'" \
            0 "Write restrictive resource policy"

        # The authorized key keeps working under the restrictive policy
        CLEVIS_CONFIG_ALLOWED="{\"servers\":[{\"url\":\"${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}\",\"cert\":\"${CERT_VALUE}\"}],\"path\":\"${TEST_KEY_URI}\"}"
        rlRun 'echo -n "${TEST_PLAINTEXT}" | clevis encrypt trustee "${CLEVIS_CONFIG_ALLOWED}" > "${TMP_DIR}/encrypted_allowed.jwe" 2> "${TMP_DIR}/encrypt_allowed.log"' \
            0 "clevis encrypt with allowed key succeeds"
        rlRun 'clevis decrypt < "${TMP_DIR}/encrypted_allowed.jwe" > "${TMP_DIR}/decrypted_allowed.txt" 2> "${TMP_DIR}/decrypt_allowed.log"' \
            0 "clevis decrypt with allowed key succeeds"
        DECRYPTED_ALLOWED=$(<"${TMP_DIR}/decrypted_allowed.txt")
        rlAssertEquals "Decrypted plaintext matches original (restrictive policy)" \
            "${DECRYPTED_ALLOWED}" "${TEST_PLAINTEXT}"

        # The restricted key is denied: the resource fetch fails the
        # policy check, so clevis encrypt must fail and write no blob
        CLEVIS_CONFIG_RESTRICTED="{\"servers\":[{\"url\":\"${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}\",\"cert\":\"${CERT_VALUE}\"}],\"path\":\"${RESTRICTED_KEY_URI}\"}"
        rlRun 'echo -n "${TEST_PLAINTEXT}" | clevis encrypt trustee "${CLEVIS_CONFIG_RESTRICTED}" > "${TMP_DIR}/encrypted_restricted.jwe" 2> "${TMP_DIR}/encrypt_restricted.log"' \
            1-255 "clevis encrypt with restricted key denied by policy"
        rlRun "test ! -s '${TMP_DIR}/encrypted_restricted.jwe'" 0 "No encrypted blob written for the denied key"
        if [[ -s "${TMP_DIR}/encrypt_restricted.log" ]]; then
            rlLog "=== clevis encrypt stderr (restricted key) ==="
            rlLog "$(cat "${TMP_DIR}/encrypt_restricted.log")"
        fi
    rlPhaseEnd

    # ==================================================================
    #   TEST 3: clevis decrypt must fail when KBS is unreachable
    # ==================================================================
    rlPhaseStartTest "clevis decrypt fails when KBS is stopped"
        if [[ -s "${TMP_DIR}/encrypted.jwe" ]]; then
            # Stop KBS container
            rlRun "podman stop ${KBS_CONTAINER}" 0 "Stop KBS container"

            rlRun 'clevis decrypt < "${TMP_DIR}/encrypted.jwe" > /dev/null 2> "${TMP_DIR}/decrypt_noserver.log"' 1-255 "clevis decrypt fails without KBS"

            rlRun "podman start ${KBS_CONTAINER}" 0 "Restart KBS container"
            rlRun "sleep 2"
        else
            rlLog "Skipping: no encrypted blob from Test 1"
        fi
    rlPhaseEnd

    # ==================================================================
    #   CLEANUP
    # ==================================================================
    rlPhaseStartCleanup "Tear down KBS and clean up"
        # Show KBS log on test failure
        if ! rlGetTestState; then
            rlLog "=== KBS Container Log (showing due to test failure) ==="
            rlRun "podman logs ${KBS_CONTAINER}" 0,1 "Show KBS container log"
        fi

        trusteeStopKbsContainer "${KBS_CONTAINER}"

        rlRun "rm -rf ${TMP_DIR}" 0 "Remove test temporary directory"
        rlRun "rm -rf AdminKeys"
        rlRun "rm -rf TeeKeys"
        rlRun "rm -rf config"
        # Clean up filesystem artifacts (profile-specific paths); the AS
        # policy is only removed when this test created it (legacy profile)
        rlRun "rm -f '${RESOURCE_FILE}' '${RESTRICTED_FILE}' '${TRUSTEE_KBS_REPO_DIR}/tee_pubkey.pem'" \
            0 "Remove test resources and TEE public key"
        if [[ "${TRUSTEE_KBS_PROFILE}" == "legacy" ]]; then
            rlRun "rm -f '${TRUSTEE_KBS_RESOURCE_POLICY_FILE}' '${TRUSTEE_KBS_AS_WORK_DIR}/opa/default.rego'" \
                0 "Remove test policies"
        else
            rlRun "rm -f '${TRUSTEE_KBS_RESOURCE_POLICY_FILE}'" 0 "Remove test resource policy"
        fi
        if [[ "$HTTP_MODE" == "https" ]]; then
            rlRun "rm -rf HttpsCerts"
        fi
    rlPhaseEnd

rlJournalEnd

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

# Minimal functional test for clevis-pin-trustee.
#
# Tests the clevis encrypt/decrypt round-trip against a KBS server
# using mock attestation. On non-TEE hardware, trustee-attester
# auto-falls back to the sample attester. KBS with allow_all.rego
# policy accepts sample attestation evidence.
#
# KBS runs in a container because the RPM-packaged binary
# (trustee-kbs) is compiled without the coco-as-builtin feature.
# The RCAR auth endpoint requires this feature; without it, KBS
# returns PluginNotFound for POST /kbs/v0/auth. The container
# image is built with coco-as-builtin support.
#
# The container image is pinned to a specific version because
# the RCAR protocol version must match exactly between client
# and server (strict =X.Y.Z check). Functional/main.fmf selects
# a verified image per distro according to the trustee-guest-
# components version shipped there (legacy clients speak RCAR
# 0.2.0, v0.22 and newer speak 0.4.0); the historical 0.2.0-era
# pin stays as the fallback. The TRUSTEE_KBS_PROFILE selected
# alongside the image also drives the config format and the
# filesystem layout for resources and policies.
#
# Chain:
#   clevis encrypt trustee '<config>'
#     -> clevis-pin-trustee encrypt
#       -> trustee-attester --url <url> get-resource --path <path>
#         -> RCAR: POST /kbs/v0/auth + POST /kbs/v0/attest
#         -> GET /kbs/v0/resource/<path> (returns JWE)
#         -> decrypts JWE internally, outputs base64(key)
#       -> parses key as {"key_type":"oct","key":"<hex>"}
#       -> encrypts plaintext with JWE (Dir + A256GCM)
#   clevis decrypt (same fetch flow, then decrypts JWE)

# Should be set in main.fmf
HTTP_MODE="${HTTP_MODE:-http}"

# Attestation mode:
#   mock (default) - the sample attester fallback is used on non-TEE
#     hardware with allow_all policies; runs on plain VMs (tier plans)
#   real - requires a confidential VM: trustee-attester must use the
#     real TEE attester (AMD SEV-SNP / Intel TDX); the test fails fast
#     without TEE hardware and asserts the sample fallback did not run
#     (set by /Plans/clevis-pin-trustee)
ATTESTATION_MODE="${ATTESTATION_MODE:-mock}"
if [[ "${ATTESTATION_MODE}" != "mock" && "${ATTESTATION_MODE}" != "real" ]]; then
    echo "Invalid ATTESTATION_MODE '${ATTESTATION_MODE}', must be 'mock' or 'real'" >&2
    exit 1
fi

# Test key in the format clevis-pin-trustee expects.
TEST_KEY_JSON='{"key_type":"oct","key":"2b442dd5db4478367729ef8bbf2e7480"}'
TEST_KEY_PATH="default/keys/clevis-test-key"
TEST_PLAINTEXT="Hello from clevis-pin-trustee minimal test"

# KBS filesystem paths come from the TRUSTEE_KBS_* variables selected by
# trusteeSelectCompatibility (legacy or v022 profile) - do not hardcode
# them here, the two KBS generations use different layouts.

# KBS container settings
# The KBS container image must match the RCAR protocol version of the
# trustee-guest-components RPM embedded in clevis-pin-trustee - the KBS
# server enforces a strict =X.Y.Z protocol match on POST /kbs/v0/auth
# and rejects everything else with 401 RcarAuthFailed ("KBS Client
# Protocol Version Mismatch"). Functional/main.fmf may select
# TRUSTEE_GUEST_COMPONENTS_KBS_IMAGE and TRUSTEE_KBS_PROFILE per distro
# (verified image/vendor combinations); honor them. When neither is set
# (e.g. on distros without an fmf mapping), trusteeRequireKbsImage
# fills in a profile-matched fallback after the profile has been
# selected, so the image always belongs to the same KBS generation as
# the config and filesystem layout - never mix the generations.
KBS_IMAGE="${KBS_IMAGE:-${TRUSTEE_GUEST_COMPONENTS_KBS_IMAGE:-}}"
KBS_CONTAINER="kbs-clevis-test"

rlJournalStart

    rlPhaseStartSetup "Configure and start KBS for mock attestation"
        rlRun 'rlImport "./test-helpers"' || rlDie "cannot import trustee-tests/test-helpers library"

        # Create a test-local temporary directory
        rlRun "TMP_DIR=\$(mktemp -d)" 0 "Create test temporary directory"

        # Check prerequisites
        rlAssertRpm clevis
        rlAssertRpm clevis-pin-trustee
        rlRun "which trustee-attester" 0 "trustee-attester must be available"
        rlRun "which podman" 0 "podman must be available"

        # Real-attestation mode requires actual TEE hardware; fail fast
        # with a clear message instead of failing later on attestation
        if [[ "${ATTESTATION_MODE}" == "real" ]]; then
            rlRun "ls /dev/sev* /dev/tdx* 2>/dev/null | grep -q ." 0 "TEE device must be present (confidential VM required)"
            rlLog "ATTESTATION_MODE=real: real TEE attester will be used"
        fi

        # Set up HTTPS if needed
        if [[ "$HTTP_MODE" == "https" ]]; then
            HTTPS_CERTS="--cert-file ${PWD}/HttpsCerts/host.crt"
            trusteeGenerateHTTPCerts
        fi

        # Generate admin keys (Ed25519, for KBS admin API authentication)
        trusteeGenerateAdminKeys

        # Generate TEE key pair (RSA, public key deployed to KBS repository)
        trusteeGenerateTeeKey

        # Create KBS config; this also selects the TRUSTEE_KBS_PROFILE
        # (from the environment or from the installed
        # trustee-guest-components version) together with the matching
        # TRUSTEE_KBS_* filesystem layout
        trusteeCreateKbsConfig "${HTTP_MODE}"

        # Fill in a profile-matched KBS image when none was provided
        trusteeRequireKbsImage "${KBS_IMAGE}"

        # The resource identifier the client asks for is
        # profile-specific: the v022 client expects the kbs:/// URI
        # scheme while the legacy client uses the plain repository path
        TEST_KEY_URI=$(trusteeResourceUri "${TEST_KEY_PATH}")
        rlLog "Resource URI for this profile: ${TEST_KEY_URI}"

        # ---- Place resources and policy in filesystem ----
        # The layout is profile-specific (see trusteeSelectCompatibility):
        # the legacy KBS reads nested resource directories, a resource
        # policy from the policy path and an AS policy from its work_dir;
        # the v022 KBS keeps every resource as a single flat file in a
        # local_fs kv storage (trusteeResourceFile encodes the path) and
        # only needs the resource policy to be provisioned.

        # 1. KBS resource access policy (allow_all)
        rlRun "mkdir -p '${TRUSTEE_KBS_POLICY_DIR}' '${TRUSTEE_KBS_AS_WORK_DIR}/opa'" \
            0 "Create KBS policy directories"
        rlRun "printf '%s\n' 'package policy' '' 'default allow = true' > '${TRUSTEE_KBS_RESOURCE_POLICY_FILE}'" \
            0 "Write KBS resource access policy"
        rlAssertExists "${TRUSTEE_KBS_RESOURCE_POLICY_FILE}" "KBS resource policy file"

        # 2. Attestation service policy (allow_all for sample attester
        #    evidence) - only the legacy KBS generation reads it from a file
        if [[ "${TRUSTEE_KBS_PROFILE}" == "legacy" ]]; then
            rlRun "printf '%s\n' 'package policy' '' 'default allow = true' > '${TRUSTEE_KBS_AS_WORK_DIR}/opa/default.rego'" \
                0 "Write AS attestation policy"
            rlAssertExists "${TRUSTEE_KBS_AS_WORK_DIR}/opa/default.rego" "AS attestation policy file"
        fi

        # 3. Test key resource in the KBS repository
        RESOURCE_FILE=$(trusteeResourceFile "${TEST_KEY_PATH}")
        rlRun "mkdir -p '$(dirname "${RESOURCE_FILE}")'" 0 "Create resource directory"
        rlRun "echo -n '${TEST_KEY_JSON}' > '${RESOURCE_FILE}'" 0 "Write test key resource"
        rlAssertExists "${RESOURCE_FILE}" "Test key resource file"

        # ---- Start KBS in container ----
        # The RPM binary (trustee-kbs) lacks the coco-as-builtin feature,
        # so RCAR attestation (POST /kbs/v0/auth) fails with PluginNotFound.
        # The container image is built with coco-as-builtin support.
        trusteeStartKbsContainer "${KBS_CONTAINER}" "${KBS_IMAGE}"
    rlPhaseEnd

    if [[ "${ATTESTATION_MODE}" == "real" ]]; then
        # Log the TEE environment and run a direct attestation attempt so
        # that a real-attestation failure can be told apart from a
        # clevis-pin-trustee problem.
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
                get-resource --path '${TEST_KEY_URI}'" 0-255 "Direct get-resource via trustee-attester"
        rlPhaseEnd
    fi

    # ==================================================================
    #   TEST 1: clevis encrypt + decrypt round-trip
    # ==================================================================
    rlPhaseStartTest "clevis encrypt/decrypt round-trip with trustee pin"
        # Build the clevis trustee pin config JSON.
        # The "cert" field must contain the PEM certificate CONTENT, not a file path.
        # clevis-pin-trustee writes this value to a temp file and passes it to
        # trustee-attester --cert-file.
        if [[ "$HTTP_MODE" == "https" ]]; then
            CERT_VALUE=$(awk '{printf "%s\\n", $0}' "${PWD}/HttpsCerts/host.crt")
        else
            CERT_VALUE=""
        fi

        CLEVIS_CONFIG="{\"servers\":[{\"url\":\"${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}\",\"cert\":\"${CERT_VALUE}\"}],\"path\":\"${TEST_KEY_URI}\"}"
        rlLog "Clevis trustee config: ${CLEVIS_CONFIG}"

        # Encrypt
        rlRun 'echo -n "${TEST_PLAINTEXT}" | clevis encrypt trustee "${CLEVIS_CONFIG}" > "${TMP_DIR}/encrypted.jwe" 2> "${TMP_DIR}/encrypt.log"' 0 "clevis encrypt trustee"

        # In real-attestation mode the sample-attester fallback must not
        # have been used - the round-trip must have gone through the
        # hardware TEE attester
        if [[ "${ATTESTATION_MODE}" == "real" ]]; then
            # Case-insensitive: the assertion must not silently weaken
            # to a no-op when the fallback message casing drifts.
            rlAssertNotGrep "Sample Attester" "${TMP_DIR}/encrypt.log" "-i -q" \
                "real attestation mode: the sample attester fallback was not used"
            if [[ -s "${TMP_DIR}/encrypt.log" ]]; then
                rlLog "=== clevis encrypt stderr ==="
                rlLog "$(cat "${TMP_DIR}/encrypt.log")"
            fi
        fi

        # Decrypt
        rlRun 'clevis decrypt < "${TMP_DIR}/encrypted.jwe" > "${TMP_DIR}/decrypted.txt" 2> "${TMP_DIR}/decrypt.log"' 0 "clevis decrypt"

        DECRYPTED=$(<"${TMP_DIR}/decrypted.txt")
        rlAssertEquals "Decrypted plaintext matches original" "${DECRYPTED}" "${TEST_PLAINTEXT}"
    rlPhaseEnd

    # ==================================================================
    #   TEST 2: clevis decrypt must fail when KBS is unreachable
    # ==================================================================
    rlPhaseStartTest "clevis decrypt fails when KBS is stopped"
        if [[ -s "${TMP_DIR}/encrypted.jwe" ]]; then
            # Stop KBS container
            rlRun "podman stop ${KBS_CONTAINER}" 0 "Stop KBS container"

            rlRun 'clevis decrypt < "${TMP_DIR}/encrypted.jwe" > /dev/null 2> "${TMP_DIR}/decrypt_noserver.log"' 1-255 "clevis decrypt fails without KBS"

            # Restart KBS container for cleanup phase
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
        rlRun "rm -f '${RESOURCE_FILE}' '${TRUSTEE_KBS_REPO_DIR}/tee_pubkey.pem'" \
            0 "Remove test resource and TEE public key"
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

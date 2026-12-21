#!/bin/bash
# vim: dict+=/usr/share/beakerlib/dictionary.vim cpt=.,w,b,u,t,i,k
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Description: provides basic function for token manipulation
#   Authors: Patrik Koncity <pkoncity@redhat.com>
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   Copyright (c) 2025 Red Hat, Inc.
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
#   library-prefix = trustee
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# Include Beaker environment
. /usr/share/beakerlib/beakerlib.sh || exit 1

true <<'=cut'
=pod

=head1 NAME

trustee-tests/test-helpers - provides shell function for trustee testing

=head1 DESCRIPTION

The library provides shell function to ease trustee test implementation.

=cut

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#   Variables
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# we are using hardcoded paths so they are preserved due to reboots
export __INTERNAL_trusteeTmpDir
[ -n "$__INTERNAL_trusteeTmpDir" ] || __INTERNAL_trusteeTmpDir="/var/tmp/trusteeLib"

# --- Script Variables ---
# Using localhost for both server and client
export SERVER_CN="localhost"
export SERVER_IP="127.0.0.1"
export SERVER_PORT="8080"
export TRUSTEE_DIR="trustee"
export TEST_DISK_IMG="test_disk.img"
export TEST_DISK_DEV="/dev/loop0"
# For Azure SEV-SNP VMs, this is the correct attester
export ATTESTER_TYPE="az-snp-vtpm-attester"

# KBS layout and configuration changed with RCAR 0.4.0. The profile can be
# selected by the test plan or derived from the installed guest-components RPM.
export TRUSTEE_KBS_PROFILE="${TRUSTEE_KBS_PROFILE:-}"
export TRUSTEE_KBS_REPO_DIR="${TRUSTEE_KBS_REPO_DIR:-}"
export TRUSTEE_KBS_POLICY_DIR="${TRUSTEE_KBS_POLICY_DIR:-}"
export TRUSTEE_KBS_RESOURCE_POLICY_FILE="${TRUSTEE_KBS_RESOURCE_POLICY_FILE:-}"
export TRUSTEE_KBS_AS_WORK_DIR="${TRUSTEE_KBS_AS_WORK_DIR:-}"
export TRUSTEE_KBS_STORAGE_DIR="${TRUSTEE_KBS_STORAGE_DIR:-}"

# KBS server settings used by trusteeStartPackagedKbs. The server
# listens on SERVER_IP:SERVER_PORT like the other KBS flavors.
export KBS_CONFIG="${KBS_CONFIG:-kbs-config.toml}"
export KBS_LOG="${KBS_LOG:-kbs.log}"
# PID of the KBS server started by trusteeStartPackagedKbs or
# trusteeStartKbsServer, usable by tests e.g. for
# 'rlAssertExists /proc/$KBS_PID'
export KBS_PID=""

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#   Functions
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeSelectCompatibility

Selects the KBS compatibility profile for the installed guest-components
version and exports the profile-specific paths used by the tests.

    trusteeSelectCompatibility

The test plan may set C<TRUSTEE_KBS_PROFILE> explicitly. Otherwise, versions
before C<0.22> select the C<legacy> profile and C<0.22> or newer versions use
the C<v022> profile.

=cut

trusteeSelectCompatibility() {
    if [[ -z "${TRUSTEE_KBS_PROFILE}" ]]; then
        local guest_version
        guest_version=$(rpm -q --qf '%{VERSION}' trustee-guest-components 2>/dev/null || true)
        local guest_major=0
        local guest_minor=0
        IFS=. read -r guest_major guest_minor _ <<< "${guest_version}"

        if (( guest_major > 0 || guest_minor >= 22 )); then
            TRUSTEE_KBS_PROFILE="v022"
        else
            TRUSTEE_KBS_PROFILE="legacy"
        fi
    fi

    case "${TRUSTEE_KBS_PROFILE}" in
        legacy)
            TRUSTEE_KBS_REPO_DIR="/opt/confidential-containers/kbs/repository"
            TRUSTEE_KBS_POLICY_DIR="/opa/confidential-containers/kbs"
            TRUSTEE_KBS_RESOURCE_POLICY_FILE="${TRUSTEE_KBS_POLICY_DIR}/policy.rego"
            TRUSTEE_KBS_AS_WORK_DIR="/opt/confidential-containers/attestation-service"
            TRUSTEE_KBS_STORAGE_DIR=""
            ;;
        v022)
            TRUSTEE_KBS_STORAGE_DIR="/opt/confidential-containers/trustee"
            TRUSTEE_KBS_REPO_DIR="${TRUSTEE_KBS_STORAGE_DIR}/repository"
            TRUSTEE_KBS_POLICY_DIR="${TRUSTEE_KBS_STORAGE_DIR}/kbs"
            TRUSTEE_KBS_RESOURCE_POLICY_FILE="${TRUSTEE_KBS_POLICY_DIR}/resource-policy.rego"
            TRUSTEE_KBS_AS_WORK_DIR="/opt/confidential-containers/attestation-service"
            ;;
        *)
            rlDie "Unknown TRUSTEE_KBS_PROFILE '${TRUSTEE_KBS_PROFILE}'."
            return 1
            ;;
    esac

    export TRUSTEE_KBS_PROFILE TRUSTEE_KBS_REPO_DIR TRUSTEE_KBS_POLICY_DIR
    export TRUSTEE_KBS_RESOURCE_POLICY_FILE TRUSTEE_KBS_AS_WORK_DIR
    export TRUSTEE_KBS_STORAGE_DIR
}

true <<'=cut'
=pod

=head2 trusteeAssertGuestComponentsVersion

Checks the installed guest-components RPM against the optional expected
version prefix supplied by C<TRUSTEE_GUEST_COMPONENTS_EXPECTED_VERSION>, or
against the minimum version supplied by
C<TRUSTEE_GUEST_COMPONENTS_MIN_VERSION>. Returns successfully when neither
version constraint is configured.

    trusteeAssertGuestComponentsVersion

=cut

trusteeAssertGuestComponentsVersion() {
    local expected="${TRUSTEE_GUEST_COMPONENTS_EXPECTED_VERSION:-}"
    local minimum="${TRUSTEE_GUEST_COMPONENTS_MIN_VERSION:-}"
    if [[ -z "${expected}" && -z "${minimum}" ]]; then
        return 0
    fi

    local actual
    actual=$(rpm -q --qf '%{VERSION}' trustee-guest-components 2>/dev/null) || \
        rlDie "Could not determine trustee-guest-components version."

    if [[ -n "${expected}" && "${actual}" != "${expected}"* ]]; then
        rlDie "Expected trustee-guest-components ${expected}*, found ${actual}."
    fi

    if [[ -n "${minimum}" ]]; then
        local actual_major=0 actual_minor=0 actual_patch=0
        local minimum_major=0 minimum_minor=0 minimum_patch=0
        IFS=. read -r actual_major actual_minor actual_patch <<< "${actual}"
        IFS=. read -r minimum_major minimum_minor minimum_patch <<< "${minimum}"

        if (( actual_major < minimum_major ||
              (actual_major == minimum_major && actual_minor < minimum_minor) ||
              (actual_major == minimum_major && actual_minor == minimum_minor && actual_patch < minimum_patch) )); then
            rlDie "Expected trustee-guest-components >= ${minimum}, found ${actual}."
        fi
    fi
}

true <<'=cut'
=pod

=head2 trusteeResourceUri

Prints the resource identifier expected by the selected KBS client profile.
Legacy clients receive a path-only identifier; v0.22 clients receive a
C<kbs:///...> URI.

    trusteeResourceUri RESOURCE_PATH

=cut

trusteeResourceUri() {
    local resource_path="$1"

    if [[ "${TRUSTEE_KBS_PROFILE}" == "v022" ]]; then
        printf 'kbs:///%s' "${resource_path}"
    else
        printf '%s' "${resource_path}"
    fi
}

true <<'=cut'
=pod

=head2 trusteeResourceFile

Prints the filesystem path used to provision a resource in the selected KBS
storage backend. The v0.22 key-value backend stores slash separators as
C<\\x2F> in the LocalFs filename.

    trusteeResourceFile RESOURCE_PATH

=cut

trusteeResourceFile() {
    local resource_path="$1"

    if [[ "${TRUSTEE_KBS_PROFILE}" == "v022" ]]; then
        local encoded_path="${resource_path//\//\\x2F}"
        printf '%s/%s' "${TRUSTEE_KBS_REPO_DIR}" "${encoded_path}"
    else
        printf '%s/%s' "${TRUSTEE_KBS_REPO_DIR}" "${resource_path}"
    fi
}

true <<'=cut'
=pod

=head2 trusteeRequireKbsImage

Uses the supplied KBS container image, or selects a profile-compatible
fallback image when no mapping is provided.

    trusteeRequireKbsImage IMAGE

=cut

trusteeRequireKbsImage() {
    local image="$1"

    if [[ -z "${image}" ]]; then
        case "${TRUSTEE_KBS_PROFILE}" in
            legacy)
                image="ghcr.io/confidential-containers/staged-images/kbs:a150bcccf847361593a53df0e044ddbc07914ced"
                ;;
            v022)
                image="ghcr.io/confidential-containers/staged-images/kbs@sha256:d00fda6ada6b117b2cb72f013f5e5488f2768115044a4e081d64ebfd74f12790"
                ;;
            *)
                rlDie "No KBS image fallback exists for TRUSTEE_KBS_PROFILE '${TRUSTEE_KBS_PROFILE}'."
                return 1
                ;;
        esac

        KBS_IMAGE="${image}"
        export KBS_IMAGE
        rlLog "Using fallback KBS image '${KBS_IMAGE}' for profile '${TRUSTEE_KBS_PROFILE}'."
    fi
}

true <<'=cut'
=pod

=head2 trusteeCreateKbsConfig

Generates the profile-specific kbs-config.toml file with HTTP or HTTPS
support.

    trusteeCreateKbsConfig MODE [SERVER_IP] [SERVER_PORT]

=over

=item MODE

The server mode, either C<http> or C<https>.

=item SERVER_IP

Optional server bind address. Defaults to C<SERVER_IP>.

=item SERVER_PORT

Optional server port. Defaults to C<SERVER_PORT>.

=back

=cut

trusteeCreateKbsConfig() {
    trusteeSelectCompatibility

    # --- Parameter Validation ---
    if [[ "$1" != "http" && "$1" != "https" ]]; then
        rlFail "Invalid mode specified. Must be 'http' or 'https'."
        return 1
    fi

    # Use arguments if provided, otherwise fall back to global library variables.
    local mode="$1"
    local server_ip=${2:-$SERVER_IP}
    local server_port=${3:-$SERVER_PORT}

    # Now, validate that we have a value from either the argument or the global var.
    if [ -z "$server_ip" ] || [ -z "$server_port" ]; then
        rlFail "Server IP and Port must be provided as arguments or set as global variables (SERVER_IP, SERVER_PORT)."
        return 1
    fi

    local output_dir="config"
    local output_file="${output_dir}/kbs-config.toml"

    # --- Prepare Mode-Specific Settings ---
    local http_server_settings=""
    if [ "$mode" = "https" ]; then
        # Use printf for safe, multi-line string assignment.
        printf -v http_server_settings '%s\n%s\n%s' \
            "insecure_http = false" \
            "private_key = \"$(pwd)/HttpsCerts/host.key\"" \
            "certificate = \"$(pwd)/HttpsCerts/host.crt\""
    else # http mode
        http_server_settings="insecure_http = true"
    fi

    # Ensure the output directory exists
    rlRun "mkdir -p \"${output_dir}\"" 0 "Create config directory"
    rlLog "Generating KBS config file for ${mode} mode at '${output_file}'..."

    # --- Create Config File ---
    if [[ "${TRUSTEE_KBS_PROFILE}" == "v022" ]]; then
        cat > "${output_file}" <<EOF
[http_server]
${http_server_settings}
sockets = ["${server_ip}:${server_port}"]

[attestation_token]
insecure_header_jwk = true

[attestation_service]
type = "coco_as_builtin"
work_dir = "${TRUSTEE_KBS_AS_WORK_DIR}"

[attestation_service.attestation_token_config]
type = "Ear"
duration_min = 5

[attestation_service.rvps_config]
type = "BuiltIn"

[admin]
authorization_mode = "InsecureAllowAll"

[[plugins]]
name = "resource"
storage_backend_type = "kvstorage"

[storage_backend]
storage_type = "local_fs"

[storage_backend.backends.local_fs]
dir_path = "${TRUSTEE_KBS_STORAGE_DIR}"
EOF
    else
        cat > "${output_file}" <<EOF
[http_server]
${http_server_settings}
sockets = ["${server_ip}:${server_port}"]

[attestation_token]
insecure_key = true
extra_teekey_paths = ["/opt/confidential-containers/kbs/repository/tee_pubkey.pem"]

[attestation_service]
type = "coco_as_builtin"
work_dir = "/opt/confidential-containers/attestation-service"
policy_engine = "opa"

[attestation_service.attestation_token_broker]
type = "Ear"
duration_min = 5

[attestation_service.rvps_config]
type = "BuiltIn"

[policy_engine]
policy_path = "/opa/confidential-containers/kbs/policy.rego"

[admin]
insecure_api = true

[[plugins]]
name = "resource"
type = "LocalFs"
dir_path = "${TRUSTEE_KBS_REPO_DIR}"
EOF
    fi

    rlRun "mkdir -p '${TRUSTEE_KBS_REPO_DIR}' '${TRUSTEE_KBS_POLICY_DIR}' '${TRUSTEE_KBS_AS_WORK_DIR}'" \
        0 "Create KBS compatibility directories"
    if [[ -n "${TRUSTEE_KBS_STORAGE_DIR}" ]]; then
        rlRun "mkdir -p '${TRUSTEE_KBS_STORAGE_DIR}'" 0 "Create KBS storage directory"
    fi

    rlLog "KBS config file created successfully."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeCreateLuksTestDisk

Creates a 1GB LUKS-encrypted disk image file for use in tests.

    trusteeCreateLuksTestDisk [DISK_IMAGE_PATH] [LOOP_DEVICE]

=over

=item DISK_IMAGE_PATH (optional)

The path for the disk image file to be created. Defaults to the value of the global TEST_DISK_IMG variable.

=item LOOP_DEVICE (optional)

The loopback device to use (e.g., /dev/loop0). Defaults to the value of the global TEST_DISK_DEV variable.

=back

The function performs the following steps:
1. Creates a 1GB file filled with zeros.
2. Attaches the file to the specified loopback device.
3. Generates a new LUKS key file named luks-key.
4. Formats the device with LUKS using the new key.
5. Temporarily opens the encrypted device to create an ext4 filesystem inside it.
6. Closes the device, leaving it in a ready-to-use encrypted state.

The function includes safety checks and will skip creation if the disk image file already exists or the loop device is already in use.

=cut

trusteeCreateLuksTestDisk() {
    # Use arguments if provided, otherwise fall back to global library variables.
    local disk_img=${1:-$TEST_DISK_IMG}
    local loop_dev=${2:-$TEST_DISK_DEV}
    local luks_key_file="luks-key"
    local luks_mapper_name="luks-disk"
    # --- Safety Checks ---
    if [ -b "$loop_dev" ] && losetup "$loop_dev" &>/dev/null; then
        rlLog "Loop device '${loop_dev}' is already in use. Skipping disk creation."
        return 0
    fi
    if [ -f "$disk_img" ]; then
        rlLog "Disk image '${disk_img}' already exists. Skipping disk creation."
        return 0
    fi
    rlLog "Creating new LUKS test disk at '${disk_img}'..."
    # 1. Create a loopback device to act as a disk
    rlRun "dd if=/dev/zero of=\"${disk_img}\" bs=1G count=1" 0 "Create disk image file"
    rlRun "losetup \"${loop_dev}\" \"${disk_img}\"" 0 "Attach image to loop device"
    rlAssertExists "${loop_dev}" "Loop device should exist"
    # 2. Create LUKS key and format the disk
    rlRun "dd bs=32 count=1 if=/dev/random > \"${luks_key_file}\"" 0 "Generate LUKS key"
    rlRun "cryptsetup --batch-mode luksFormat \"${loop_dev}\" --key-file ./${luks_key_file}" 0 "Format disk with LUKS"
    # 3. Temporarily open the new LUKS device to create a filesystem
    rlRun "cryptsetup luksOpen \"${loop_dev}\" \"${luks_mapper_name}\" --key-file ./${luks_key_file}" 0 "Open LUKS device"
    # 4. Create an ext4 filesystem inside it
    rlRun "mkfs.ext4 /dev/mapper/${luks_mapper_name}" 0 "Create ext4 filesystem"
    # 5. Close it again, leaving it ready for the test
    rlRun "cryptsetup luksClose \"${luks_mapper_name}\"" 0 "Close LUKS device"
    rlLog "LUKS test disk created successfully."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeCreateMountScript

Generates and makes executable a script to mount the LUKS test disk.

    trusteeCreateMountScript DATA_DISK_UUID

=over

=item DATA_DISK_UUID (required)

The unique UUID of the LUKS-formatted disk that needs to be mounted.

=back

This function creates a script named mount-luks-disk.sh inside the directory specified by the __INTERNAL_trusteeTmpDir variable.

The commands used inside the generated script depend on the build mode:
- The attest command always uses /usr/local/bin/kbs-client.
- The get-resource command uses trustee-attester if TRUSTEE_RPM is true, otherwise it also uses /usr/local/bin/kbs-client.

The function outputs the full path to the script so it can be executed by the caller.

=cut

trusteeCreateMountScript() {
    # --- Parameter Validation ---
    if [ -z "$1" ]; then
        rlFail "DATA_DISK_UUID must be provided as an argument."
        return 1
    fi
    local data_disk_uuid="$1"
    # Check for required global variables
    if [ -z "$HTTP_MODE" ] || [ -z "$SERVER_CN" ] || [ -z "$SERVER_PORT" ] || [ -z "$TRUSTEE_DIR" ]; then
        rlFail "Required global variables (HTTP_MODE, SERVER_CN, etc.) are not set."
        return 1
    fi
    # --- Determine which tool to use for get-resource ---
    local get_resource_tool=""
    if [ "$TRUSTEE_RPM" = "true" ]; then
        # The RPM-based build uses 'trustee-attester' specifically for get-resource.
        get_resource_tool="trustee-attester"
        rlLog "Generating mount script: attest (kbs-client), get-resource (trustee-attester)."
    else
        # The git-based build uses 'kbs-client' for everything.
        get_resource_tool="/usr/local/bin/kbs-client"
        rlLog "Generating mount script: attest (kbs-client), get-resource (kbs-client)."
    fi

    local tee_key_arg="--tee-key-file \"TeeKeys/tee_key.pem\""
    local script_path="${__INTERNAL_trusteeTmpDir}/mount-luks-disk.sh"

    rlLog "Creating LUKS mount script at '${script_path}'..."

    # --- Generate The Script ---
    # The 'attest' command is now hardcoded.
cat > "${script_path}" <<-EOF
		#!/bin/bash
		set -e
		echo "--> Finding disk with UUID ${data_disk_uuid}..."
		disk=\$(blkid | grep "${data_disk_uuid}" | awk -F ': ' '{print \$1}')
		if [ -z "\$disk" ]; then
		    echo "Error: Could not find disk with UUID ${data_disk_uuid}" >&2
		    exit 1
		fi
		echo "--> Attesting to KBS to get resource token using /usr/local/bin/kbs-client..."
		/usr/local/bin/kbs-client --url "${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}" ${HTTPS_CERTS} attest ${tee_key_arg} > /tmp/attestation_token
		echo "--> Using token to get LUKS key from KBS using ${get_resource_tool}..."
		${get_resource_tool} --url "${HTTP_MODE}://${SERVER_CN}:${SERVER_PORT}" ${HTTPS_CERTS} get-resource --path default/test/luks-key | base64 -d > /tmp/luks-key
		echo "--> Unlocking and mounting LUKS disk..."
		cryptsetup luksOpen \$disk luks-disk --key-file /tmp/luks-key
		echo "--> Cleaning up temporary key files..."
		rm -f /tmp/luks-key /tmp/attestation_token
		echo "--> Mounting filesystem..."
		mkdir -p /mnt/llm_models
		mount /dev/mapper/luks-disk /mnt/llm_models
		echo "Disk mounted successfully at /mnt/llm_models"
	EOF
    # --- Make The Script Executable ---
    rlRun "chmod +x \"${script_path}\"" 0 "Make mount script executable"
    # --- Output The Script Path ---
    echo "${script_path}"
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeGenerateAdminKeys

Generates an Ed25519 private and public key pair (private.key and public.pub).

    trusteeGenerateAdminKeys [KEY_DIR]

=over

=item KEY_DIR (optional)

The directory where the key files will be saved. Defaults to config.

=back

This function first checks if private.key or public.pub already exist in the target directory. If they do, the function will skip the generation process to avoid overwriting existing keys.

=cut

trusteeGenerateAdminKeys() {
    # Set the output directory, defaulting to 'config' if not provided.
    local key_dir=${1:-"AdminKeys"}
    local private_key="${key_dir}/private.key"
    local public_key="${key_dir}/public.pub"
    # Check if either key file already exists to avoid overwriting them.
    if [ -f "$private_key" ] || [ -f "$public_key" ]; then
        rlLog "Admin keys already exist in '${key_dir}'. Skipping generation."
        return 0
    fi
    rlLog "Generating new admin keys in '${key_dir}'..."
    # Ensure the target directory exists.
    rlRun "mkdir -p \"${key_dir}\"" 0 "Create key directory"
    # 1. Generate the private key.
    rlRun "openssl genpkey -algorithm ed25519 > \"${private_key}\"" 0 "Generate private key"
    # 2. Extract the public key from the private key.
    rlRun "openssl pkey -in \"${private_key}\" -pubout -out \"${public_key}\"" 0 "Extract public key"
    rlLog "Admin key generation complete."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteGenerateHTTPCerts

Generates a certificates for HTTP TLS handshake.

    trusteGenerateHTTPCerts [KEY_DIR]

=over

=item KEY_DIR (optional)

The directory where the cert files will be saved. Defaults to HttpsCerts.

=back

This function first checks if key and cert already exist in the target directory. If they do, the function will skip the generation process to avoid overwriting existing keys.

=cut

trusteeGenerateHTTPCerts() {
    # Set the output directory, defaulting to 'config' if not provided.
    local key_dir=${1:-"HttpsCerts"}
    local https_key="${key_dir}/host.key"
    local https_cert="${key_dir}/host.crt"
    rlRun "mkdir -p \"${key_dir}\"" 0 "Create key directory"
    cat <<EOF > $key_dir/host.conf
[req]
distinguished_name = req_distinguished_name
x509_extensions    = v3_ca
prompt             = no

[req_distinguished_name]
C  = CN
ST = Beijing
L  = Beijing
O  = Red Hat Inc.
OU = RHEL on Azure QE
CN = trusteeserver

[v3_ca]
subjectAltName = @alt_names

[alt_names]
DNS.1 = trusteeserver
DNS.2 = localhost
IP.1  = 127.0.0.1
IP.2  = ${SERVER_IP}
EOF
    # Check if either key file already exists to avoid overwriting them.
    if [ -f "$https_key" ] || [ -f "$https_cert" ]; then
        rlLog "Admin keys already exist in '${key_dir}'. Skipping generation."
        return 0
    fi
    # Ensure the target directory exists.
    rlRun "mkdir -p \"${key_dir}\"" 0 "Create key directory"
    rlLog "Generating new http key and cert in '${key_dir}'..."
    if [[ "${CRYPTO_ALG}" == "ML-DSA65" ]]; then
        rlRun "openssl req -x509 -nodes -days 365 -newkey mldsa65 -keyout ${https_key} -out ${https_cert} -config ${key_dir}/host.conf"
    else
        rlRun "openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout ${https_key} -out ${https_cert} -config ${key_dir}/host.conf"
    fi
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeGenerateTeeKey

Generates a 2048-bit RSA private and public key pair (tee_key.pem and tee_pubkey.pem) and copies the public key to the KBS repository.

    trusteeGenerateTeeKey [KEY_DIR]

=over

=item KEY_DIR (optional)

The directory where the key files will be saved. Defaults to test.

=back

This function first checks if tee_key.pem or tee_pubkey.pem already exist in the source directory. If they do, the function will skip the entire process.

After successful generation, the new public key is copied to the selected KBS
repository directory as tee_pubkey.pem.

=cut


trusteeGenerateTeeKey() {
    trusteeSelectCompatibility

    # Set the output directory, defaulting to 'test' if not provided.
    local key_dir=${1:-"TeeKeys"}
    local private_key="${key_dir}/tee_key.pem"
    local public_key="${key_dir}/tee_pubkey.pem"
    # Check if either key file already exists to avoid overwriting them.
    if [ -f "$private_key" ] || [ -f "$public_key" ]; then
        rlLog "TEE keys already exist in '${key_dir}'. Skipping generation."
        return 0
    fi
    rlLog "Generating new TEE keys in '${key_dir}'..."
    # Ensure the target directory exists.
    rlRun "mkdir -p \"${key_dir}\"" 0 "Create key directory"
    # 1. Generate the 2048-bit RSA private key.
    rlRun "openssl genrsa -traditional -out \"${private_key}\" 2048" 0 "Generate TEE private key"
    # 2. Extract the public key from the private key.
    rlRun "openssl rsa -in \"${private_key}\" -pubout -out \"${public_key}\"" 0 "Extract TEE public key"
    # --- Deploy Public Key ---
    rlLog "Deploying TEE public key to KBS repository..."
    local kbs_repo_dir="${TRUSTEE_KBS_REPO_DIR}"
    rlRun "mkdir -p \"${kbs_repo_dir}\"" 0 "Ensure KBS repository directory exists"
    rlRun "cp \"${public_key}\" \"${kbs_repo_dir}/tee_pubkey.pem\"" 0 "Copy TEE public key to repository"
    rlLog "TEE key generation and deployment complete."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeGetPolicyFile

Downloads the correct allow_all.rego policy file corresponding to the currently installed KBS version.

    trusteeGetPolicyFile [POLICY_NAME]

=over

=item POLICY_NAME (optional)

Name of policy file which should be downloaded.

=back

This function takes no arguments. It determines which version of the policy file to download by checking for the kbs_commit_id receipt file in the librarys temporary directory.

- If the receipt file exists, it downloads the policy from the specific commit hash found in the file.
- If the file does not exist, it downloads the policy from the main branch.

The function intelligently skips the download if the correct version of the file already exists. It outputs the full local path to the policy file so it can be used by other commands.

=cut

trusteeGetPolicyFile() {
    local receipt_file="${__INTERNAL_trusteeTmpDir}/kbs_commit_id"
    local git_ref="main" # Default to 'main'

    # Determine which version is INSTALLED based on the receipt file
    if [ -f "$receipt_file" ]; then
        # A receipt exists, so a specific commit is installed. Use it.
        git_ref=$(<"$receipt_file")
        rlLog "Receipt file found. Will download policy for commit ${git_ref}."
    else
        rlLog "No receipt file found. Will download policy from main branch."
    fi

    # --- Download the policy file corresponding to the determined version ---
    local policy_name=${1:-"allow_all.rego"}
    local output_path="${__INTERNAL_trusteeTmpDir}/${policy_name}"

    if [ -f "$output_path" ]; then
        rlLog "Policy file '${policy_name}' for ref '${git_ref}' already exists."
    else
        local policy_url="https://raw.githubusercontent.com/confidential-containers/trustee/${git_ref}/kbs/sample_policies/${policy_name}"
        rlLog "Downloading policy file '${policy_name}' from ref '${git_ref}'..."
        rlRun "curl -L -f -o \"${output_path}\" \"${policy_url}\"" 0 "Download ${policy_name}"
        rlAssertExists "${output_path}" "Policy file should have been downloaded"
    fi

    # --- Output The Policy Path ---
    # This allows the caller to capture the path for use in other commands.
    echo "${output_path}"
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeBuildAndInstallKBS

Performs an intelligent check to see if the Key Broker Service (KBS) needs to be built and installed, and does so if necessary.

    trusteeBuildAndInstallKBS [ATTESTER_TYPE]

=over

=item ATTESTER_TYPE (optional)

The attester type to use when building the admin client. Defaults to tdx.

=back

This function stores a receipt file (kbs_commit_id) inside the directory specified by the __INTERNAL_trusteeTmpDir variable to track the installed version.

The function's build logic changes based on the TRUSTEE_RPM environment variable:

=over

=item * If TRUSTEE_RPM is not true, it simply checks if /usr/local/bin/kbs-client exists. If it does, the build is skipped.

=item * If TRUSTEE_RPM is set to true, it performs a more advanced check:
    1. It determines the required server commit ID based on the version of the installed trustee-guest-components RPM.
    2. It checks the receipt file to find the currently installed commit ID.
    3. The build is only performed if the required commit does not match the installed commit.

=back

After a successful build, the function will create or update the receipt file if TRUSTEE_RPM was set to true, ensuring future checks are accurate.

=cut

trusteeBuildAndInstallKBS() {
    # The receipt file is now stored in the trustee-specific temporary directory.
    # The variable __INTERNAL_trusteeTmpDir is expected to be set by the parent script.
    local receipt_file="${__INTERNAL_trusteeTmpDir}/kbs_commit_id"
    local rebuild_needed=false
    local reason=""
    local required_commit_id=""

    # --- Intelligent Pre-flight Check ---
    if [ "$TRUSTEE_RPM" = "true" ]; then
        local attester_version
        attester_version=$(rpm -q --qf '%{VERSION}' trustee-guest-components 2>/dev/null | cut -d'^' -f1)

        if [ -z "$attester_version" ]; then
            rlFail "TRUSTEE_RPM=true but could not determine version of 'trustee-guest-components' RPM."
            return 1
        fi

        case "$attester_version" in
            "0.10.0") required_commit_id="c8ca7ca4b8123f4a8a07913161403397a9db594f" ;;
            "0.13.0") required_commit_id="d9eb5e0cb0aca97abe35b58908e061850ff60a51" ;;
            "0.22.0") required_commit_id="512fed65642015b849f38fb13bfdec7806639987" ;;
            *)
                rlFail "Unknown trustee-guest-components version '$attester_version'."
                return 1
                ;;
        esac

        local installed_commit_id=""
        [ -f "$receipt_file" ] && installed_commit_id=$(<"$receipt_file")

        if [ "$installed_commit_id" != "$required_commit_id" ]; then
            rebuild_needed=true
            reason="Required commit (\"$required_commit_id\") does not match installed commit (\"$installed_commit_id\")."
        else
            reason="Correct version (\"$required_commit_id\") is already installed."
        fi
    else
        # In non-RPM mode, we want the 'main' branch version.
        if [ ! -f "/usr/local/bin/kbs-client" ]; then
            rebuild_needed=true
            reason="KBS client not found."
        elif [ -f "$receipt_file" ]; then
            # A receipt file exists, meaning a specific commit is installed.
            # Since we now want 'main', we need to rebuild.
            rebuild_needed=true
            reason="A specific version is installed, but the main branch version is now required."
        else
            # The client exists and there's no receipt file, so 'main' is already installed.
            reason="KBS client from main branch already exists."
        fi
    fi

    if [ "$rebuild_needed" = "false" ]; then
        rlLog "Skipping KBS build: \"$reason\""
        return 0
    fi

    rlLog "Proceeding with KBS build: \"$reason\""

    local repo_url="https://github.com/confidential-containers/trustee.git"
    local trustee_dir="trustee"
    local attester_type=${1:-"az-snp-vtpm-attester"}

    if [ ! -d "$trustee_dir" ]; then
        rlRun "git clone \"${repo_url}\" \"${trustee_dir}\"" 0 "Clone Trustee repository"
    else
        rlLog "Directory '${trustee_dir}' already exists, skipping clone."
    fi

    pushd "$trustee_dir/kbs" || return 1

    if [ -n "$required_commit_id" ]; then
        rlLog "Checking out compatible server commit \"${required_commit_id}\"."
        rlRun "git fetch --all --tags"
        rlRun "git checkout \"${required_commit_id}\"" 0 "Checkout specific client commit"
    else
        rlLog "Building from the current branch."
        # If the main branch is not checked out, do so.
        # This is a safety measure in case the repo was left on a specific commit.
        rlRun "git checkout main" 0 "Switch to main branch"
        rlRun "git pull" 0 "Update main branch"
    fi

    rlRun "make background-check-kbs" 0 "Run KBS background check"
    rlRun "make install-kbs" 0 "Install KBS server"
    rlRun "make cli ATTESTER=\"${attester_type}\"" 0 "Build KBS admin client (Attester: \"${attester_type}\")"
    rlRun "make install-cli" 0 "Install KBS admin client"

    if [ -n "$required_commit_id" ]; then
        rlLog "Updating receipt file with commit ID \"${required_commit_id}\"."
        rlRun "mkdir -p \"${receipt_file%/*}\""
        rlRun "printf '%s' \"${required_commit_id}\" > \"${receipt_file}\""
    else
        if [ -f "$receipt_file" ]; then
            rlLog "Clearing old KBS commit receipt file."
            rlRun "rm -f \"${receipt_file}\""
        fi
    fi

    popd
    rlLog "Trustee KBS build and installation complete."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeInstallRust

Checks for and installs the Rust programming language using the official `rustup` installer.

    trusteeInstallRust

=over

=back

This function takes no arguments. It first checks if `rustc` is available in the system's `PATH`. If it is, the function does nothing. If not, it downloads and executes the `rustup-init` script to install Rust non-interactively.

After a successful installation, you will need to **restart your shell** or manually run `source "$HOME/.cargo/env"` for the `PATH` changes to apply to your interactive terminal session.

=cut

trusteeInstallRust() {
    # First, check if rustc is already in the PATH
    if command -v rustc &> /dev/null; then
        # If the command exists, rust is already installed.
        rlLog "Rust is already installed. Skipping."
        return 0
    fi

    # If rustc is not found, proceed with installation
    rlLog "Rust not found. Installing via rustup..."
    rlRun "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y" 0 "Install Rust"

    # Source the environment file to make rustc/cargo available to the rest of *this script*
    local cargo_env_path="$HOME/.cargo/env"
    if [ -f "$cargo_env_path" ]; then
        source "$cargo_env_path"
        rlLog "Sourced Rust environment for the current script session."
    else
        rlLog "ERROR: Rust installation finished, but could not find '$cargo_env_path' to source."
        return 1
    fi

    rlLog "Rust installation complete. Please restart your shell or run 'source \"\$HOME/.cargo/env\"' for the changes to take effect in your terminal."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeInstallTDXDeps

Installs Intel SGX/TDX package dependencies required for the Trustee server.

    trusteeInstallTDXDeps URL

=over

=item URL (optional)

A custom URL for the SGX RPM repository archive (`.tgz`). If this argument is not provided, the function selects a versioned Intel archive for RHEL 9.2, 9.4, 9.6, 9.8, 10.0, and 10.2. RHEL 10.3 and later 10.x releases fall back to the RHEL 10.2 archive.

=back

Returns 0 when the SGX/TDX RPMs are installed, or 1 on failure.

=cut


trusteeInstallTDXDeps() {
        local repo_url=${1:-}
        local local_filename="sgx_rpm_local_repo.tgz"
        local extracted_dir="sgx_rpm_local_repo"

        if [ -z "${repo_url}" ]; then
                local distro_version archive_distro_version sgx_release rhel10_minor
                distro_version=$(. /etc/os-release && printf '%s:%s' "${ID}" "${VERSION_ID}") || {
                        rlFail "Could not read the RHEL version from /etc/os-release."
                        return 1
                }
                case "${distro_version}" in
                        rhel:9.2) sgx_release="2.25"; archive_distro_version="9.2" ;;
                        rhel:9.4) sgx_release="2.29"; archive_distro_version="9.4" ;;
                        rhel:9.6|rhel:9.8) sgx_release="2.30.1"; archive_distro_version="${distro_version#rhel:}" ;;
                        rhel:10.0|rhel:10.2) sgx_release="2.30.1"; archive_distro_version="${distro_version#rhel:}" ;;
                        rhel:10.*)
                                rhel10_minor=${distro_version#rhel:10.}
                                if [[ "${rhel10_minor}" =~ ^[0-9]+$ ]] && (( 10#${rhel10_minor} >= 3 )); then
                                        # Intel has no RHEL 10.3+ archive yet; use the latest available (10.2) archive.
                                        sgx_release="2.30.1"
                                        archive_distro_version="10.2"
                                        rlLog "No Intel SGX archive is available for ${distro_version}; falling back to the RHEL ${archive_distro_version} archive (SGX ${sgx_release})."
                                else
                                        rlFail "No Intel SGX RPM archive is configured for ${distro_version}."
                                        return 1
                                fi
                                ;;
                        *)
                                rlFail "No Intel SGX RPM archive is configured for ${distro_version}."
                                return 1
                                ;;
                esac
                repo_url="https://download.01.org/intel-sgx/sgx-linux/${sgx_release}/distro/rhel${archive_distro_version}-server/sgx_rpm_local_repo.tgz"
        fi

        # finally install Intel SGX/DCAP packages
        rlRun "curl --fail --location --silent --show-error -o ${local_filename} ${repo_url}" 0 "Download SGX/TDX RPM archive" || return 1
        rlRun "rm -rf -- ${extracted_dir}" 0 "Remove previous SGX/TDX RPM extraction" || return 1
        rlRun "tar -xf ./${local_filename}" 0 "Extract SGX/TDX RPM archive" || return 1
        if [ ! -d "${extracted_dir}" ]; then
                rlFail "SGX/TDX RPM archive did not contain ${extracted_dir}."
                return 1
        fi
        pushd "${extracted_dir}" || return 1
        rlRun "dnf install -y ./*.rpm" 0 "Install SGX/TDX RPMs" || {
                popd
                return 1
        }
        rlRun "rpm -q libsgx-dcap-quote-verify-devel" 0 "Verify SGX DCAP dev package" || {
                popd
                return 1
        }
        popd || return 1
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeStartKbsServer

Ensures a fresh instance of the KBS server is running as a background process.

    trusteeStartKbsServer [CONFIG_FILE]

=over

=item CONFIG_FILE (optional)

The path to the KBS configuration file (kbs-config.toml). Defaults to config/kbs-config.toml.

=back

This function first uses pgrep to check if a KBS server process is already running. If an existing process is found, it will be stopped before a new one is started to ensure a clean state.

The function then starts a new server instance. The servers output is redirected to a log file named kbs.log inside the directory specified by the __INTERNAL_trusteeTmpDir variable. The new process ID is stored in the global KBS_PID variable.

=cut

trusteeStartKbsServer() {
    # --- Check for and stop any existing server ---
    # Use pgrep to see if a KBS process is already running.
    if pgrep -f "/usr/local/bin/kbs" &>/dev/null; then
        rlLog "An existing KBS server process was found. Stopping it first..."
        trusteeStopKbsServer
    fi
    # Function arguments with defaults
    local config_file=${1:-"config/kbs-config.toml"}
    local log_file="${__INTERNAL_trusteeTmpDir}/kbs.log"
    # Check if the config file exists before trying to start
    if [ ! -f "$config_file" ]; then
        rlFail "KBS config file not found at '$config_file'."
        return 1
    fi
    rlLog "Starting KBS server... Log will be at '${log_file}'"
    # Start the KBS server, redirecting all output to the log file,
    # and run it in the background (&).
    /usr/local/bin/kbs --config-file "${config_file}" &> "${log_file}" &
    # Capture the PID of the last background command.
    # KBS_PID is intentionally global so it can be used by other functions.
    KBS_PID=$!
    # Wait until the server answers HTTP requests - a live process alone
    # does not prove the API is serving (see trusteeStartKbsContainer).
    local probe_url
    probe_url=$(__trusteeKbsProbeUrl "${config_file}")
    if ! __trusteeKbsWaitReady "${probe_url}" "[[ -d /proc/${KBS_PID} ]]"; then
        rlLog "=== KBS server log ==="
        cat "${log_file}" || true
        # do not leave a broken server holding the listening port
        kill "${KBS_PID}" 2>/dev/null || true
        rlDie "KBS server failed to start (no usable answer on ${probe_url})"
    fi
    rlLog "KBS server started successfully with PID ${KBS_PID}."
}

true <<'=cut'
=pod

=head1 FUNCTIONS

=head2 trusteeStopKbsServer

Stops any running instances of the KBS server using pgrep and pkill.

    trusteeStopKbsServer

=over

=back

This function takes no arguments. It uses pgrep to search for any running KBS server processes. If any are found, it attempts to stop them gracefully before forcing them to shut down if necessary.

=cut

trusteeStopKbsServer() {
    # Use pgrep with the full binary path to safely check if the process is running.
    if pgrep -f "/usr/local/bin/kbs" &>/dev/null; then
        rlLog "Found running KBS process(es). Attempting shutdown..."

        # 1. Attempt a graceful shutdown (SIGTERM)
        pkill -f "/usr/local/bin/kbs"
        sleep 2 # Give the process time to exit cleanly

        # 2. Force shutdown (SIGKILL) if it's still running
        if pgrep -f "/usr/local/bin/kbs" &>/dev/null; then
            rlLog "KBS did not shut down gracefully. Forcing stop."
            pkill -9 -f "/usr/local/bin/kbs"
            sleep 1
        fi

        rlLog "KBS server shutdown process complete."
    else
        rlLog "No running KBS server found to stop."
    fi
}

true <<'=cut'
=pod

=head2 trusteeStartKbsContainer

Starts the KBS server in a podman container.

    trusteeStartKbsContainer [CONTAINER_NAME] [IMAGE] [CONFIG_FILE]

=over

=item CONTAINER_NAME (optional)

The name for the container. Defaults to kbs-trustee-test.

=item IMAGE (optional)

The container image to use. Defaults to ghcr.io/confidential-containers/staged-images/kbs:latest.
Callers may need to pin a specific version to match the RCAR protocol version
used by the installed trustee-guest-components RPM.

=item CONFIG_FILE (optional)

The path to the KBS configuration file. Defaults to $(pwd)/config/kbs-config.toml.
Must be an absolute path since it is bind-mounted into the container.

=back

This function is used instead of trusteeStartKbsServer when the KBS binary
on the host lacks the coco-as-builtin feature (e.g., the RPM-packaged trustee-kbs).
The container image is built with coco-as-builtin support, enabling RCAR attestation.

The function mounts the following directories into the container (matching
paths used by trusteeCreateKbsConfig):

=over

=item * Config file

=item * KBS repository, selected by TRUSTEE_KBS_PROFILE

=item * KBS policy, selected by TRUSTEE_KBS_PROFILE

=item * AS work directory (/opt/confidential-containers/attestation-service)

=item * HTTPS certificates (if HTTP_MODE is set to https)

=back

Note: The RCAR protocol version must match exactly between client and server
(strict =X.Y.Z check). If the installed trustee-guest-components RPM uses a
different protocol version than :latest, pass a pinned image as the IMAGE argument.

The function will rlDie if the container fails to start.

=cut

# Derive the readiness-probe URL for a KBS config file: read the listen
# socket and the HTTP scheme from the config, falling back to the library
# globals. Used by the KBS start helpers so the probe always targets the
# endpoint the server was actually configured with.
__trusteeKbsProbeUrl() {
    local config_file="$1"
    local scheme="http" ip="${SERVER_IP:-127.0.0.1}" port="${SERVER_PORT:-8080}" socket
    if [[ -r "${config_file}" ]]; then
        # Flatten newlines first: a caller-supplied config may spread the
        # sockets array over several lines, which line-oriented tools
        # cannot match as a single expression. Strip everything up to the
        # sockets assignment with sed (an array-closing bracket cannot be
        # matched with grep alone: a bracketed IPv6 entry carries its
        # own closing bracket inside the array).
        socket=$(tr '\n' ' ' < "${config_file}" 2>/dev/null \
            | sed -n 's/.*sockets *= */ /p' \
            | grep -oE '(\[[0-9a-fA-F:.]+\]|[0-9a-fA-F.]+):[0-9]+' \
            | head -1)
        if [[ -n "${socket}" ]]; then
            if [[ "${socket}" =~ ^(\[.*\]):([0-9]+)$ ]]; then
                # A bracketed IPv6 socket keeps its brackets: they are
                # part of the URL syntax, not of the address itself.
                ip="${BASH_REMATCH[1]}"
                port="${BASH_REMATCH[2]}"
            else
                ip="${socket%:*}"
                port="${socket##*:}"
            fi
        fi
        if grep -qE 'insecure_http *= *false' "${config_file}" 2>/dev/null \
            || grep -qE '^[[:space:]]*private_key *=' "${config_file}" 2>/dev/null; then
            scheme="https"
        fi
    fi
    printf '%s://%s:%s/kbs/v0/auth' "${scheme}" "${ip}" "${port}"
}

# The RCAR protocol version the client generation selected by the
# compatibility profile speaks, so the readiness probe can carry it in
# its request. When the profile is not selected yet, derive it the same
# way trusteeSelectCompatibility does - from the installed
# guest-components RPM, which is the client the real traffic comes
# from.
__trusteeKbsProbeVersion() {
    local profile="${TRUSTEE_KBS_PROFILE}"
    if [[ -z "${profile}" ]]; then
        local guest_version guest_major=0 guest_minor=0
        guest_version=$(rpm -q --qf '%{VERSION}' trustee-guest-components 2>/dev/null || true)
        IFS=. read -r guest_major guest_minor _ <<< "${guest_version}"
        if (( guest_major > 0 || guest_minor >= 22 )); then
            profile="v022"
        else
            profile="legacy"
        fi
    fi
    case "${profile}" in
        v022) echo "0.4.0" ;;
        *) echo "0.2.0" ;;
    esac
}

# Probe a started KBS until its auth endpoint answers or the deadline
# passes; fails fast (with the KBS log shown by the caller) when the
# server rejects every request with an RCAR protocol version mismatch.
# Returns 0 when the server is ready, 1 otherwise.
#   __trusteeKbsWaitReady PROBE_URL CHECK_ALIVE_CMD [ACCEPT_STATUS]
#
# The probe sends a complete RCAR auth request - carrying the protocol
# version of the client generation and the sample attester, which every
# KBS flavor the tests start has compiled in - so the request reaches
# the server-side version validation instead of failing the request
# format check an empty body would. A KBS of the right generation
# answers 200 with a Challenge (verified by the nonce member, so an
# unrelated service that happens to listen on the socket and answers
# 200 does not pass), or 401 when its attestation backend refuses the
# request. Both prove the auth route is served and processed. A
# protocol version mismatch, however, means the server will reject
# every request - fail fast instead of letting the client hang.
# Anything else - 404/405 from a server without the RCAR route, 5xx
# from a server still initializing - keeps polling until the deadline.
#
# ACCEPT_STATUS (optional) is an extended regex of HTTP statuses the
# caller accepts as ready, defaulting to '200|401'. The packaged KBS
# RPM ships without the coco-as-builtin feature and answers every
# /kbs/v0/auth with 404 PluginNotFound, so its caller accepts any
# status and the probe reduces to "the HTTP server answers" there.
__trusteeKbsWaitReady() {
    local probe_url="$1" check_alive="$2" accept_status="${3:-200|401}"
    local probe_version
    probe_version=$(__trusteeKbsProbeVersion)
    local probe_body
    probe_body=$(printf '{"version":"%s","tee":"sample","extra-params":{}}' "${probe_version}")
    local curl_args=(-s --max-time 2 --noproxy '*' -X POST \
        -H 'Content-Type: application/json' --data-binary "${probe_body}" \
        -w $'\n%{http_code}')
    [[ "${probe_url}" == https:* ]] && curl_args+=(-k)
    local deadline=$(( $(date +%s) + 15 )) response status body
    while (( $(date +%s) < deadline )); do
        response=$(curl "${curl_args[@]}" "${probe_url}" 2>/dev/null) && {
            status="${response##*$'\n'}"
            body="${response%$'\n'*}"
            if grep -q "Protocol Version Mismatch" <<< "${body:-}"; then
                rlFail "KBS on ${probe_url} rejects all requests: RCAR protocol version mismatch (client speaks ${probe_version}, KBS image does not match the client generation)"
                return 1
            fi
            if [[ "${status}" =~ ^(${accept_status})$ ]]; then
                # A 200 must carry the Challenge a successful auth
                # answers with; a bare 200 is some other service and
                # keeps polling until the deadline.
                if [[ "${status}" != "200" ]] || grep -q '"nonce"' <<< "${body:-}"; then
                    return 0
                fi
            fi
        }
        # bail out early when the server process/container died
        eval "${check_alive}" || break
        sleep 1
    done
    return 1
}

trusteeStartKbsContainer() {
    trusteeSelectCompatibility

    local container_name=${1:-"kbs-trustee-test"}
    local image=${2:-"ghcr.io/confidential-containers/staged-images/kbs:latest"}
    local config_file=${3:-"$(pwd)/config/kbs-config.toml"}

    # Paths must match those in the KBS config generated by trusteeCreateKbsConfig
    local kbs_repo_dir="${TRUSTEE_KBS_REPO_DIR}"
    local kbs_policy_dir="${TRUSTEE_KBS_POLICY_DIR}"
    local as_work_dir="${TRUSTEE_KBS_AS_WORK_DIR}"

    if [[ ! -f "${config_file}" ]]; then
        rlFail "KBS config file not found at '${config_file}'. Run trusteeCreateKbsConfig first."
        return 1
    fi

    rlRun "podman pull ${image}" 0 "Pull KBS container image"

    # Build volume mount list
    local podman_volumes="-v ${config_file}:${config_file}:Z"
    if [[ -n "${TRUSTEE_KBS_STORAGE_DIR}" ]]; then
        podman_volumes+=" -v ${TRUSTEE_KBS_STORAGE_DIR}:${TRUSTEE_KBS_STORAGE_DIR}:Z"
    else
        podman_volumes+=" -v ${kbs_repo_dir}:${kbs_repo_dir}:Z"
        podman_volumes+=" -v ${kbs_policy_dir}:${kbs_policy_dir}:Z"
    fi
    podman_volumes+=" -v ${as_work_dir}:${as_work_dir}:Z"

    if [[ "${HTTP_MODE}" == "https" ]]; then
        podman_volumes+=" -v $(pwd)/HttpsCerts:$(pwd)/HttpsCerts:Z"
    fi

    rlRun "podman run -d --replace --name ${container_name} --network host \
        ${podman_volumes} \
        ${image} \
        /usr/local/bin/kbs --config-file ${config_file}" \
        0 "Start KBS container"

    # Wait until the KBS HTTP API answers requests. A running container
    # alone does not prove the API is serving: a protocol or config
    # mismatch only shows up when the first request hits the server (for
    # example an RCAR protocol version mismatch between the image and the
    # client rejects every POST /kbs/v0/auth with 401), so probe the auth
    # endpoint directly.
    local probe_url
    probe_url=$(__trusteeKbsProbeUrl "${config_file}")
    if ! __trusteeKbsWaitReady "${probe_url}" \
        "podman ps --filter name=${container_name} --filter status=running --format '{{.Names}}' | grep -q ${container_name}"; then
        rlLog "=== KBS container log ==="
        podman logs "${container_name}" 2>&1
        # do not leave a broken container holding the listening port
        trusteeStopKbsContainer "${container_name}"
        rlDie "KBS failed to start (no usable answer on ${probe_url})"
    fi
    rlLog "KBS container ${container_name} is ready on ${probe_url}"
}

true <<'=cut'
=pod

=head2 trusteeStopKbsContainer

Stops and removes a KBS container started by trusteeStartKbsContainer.

    trusteeStopKbsContainer [CONTAINER_NAME]

=over

=item CONTAINER_NAME (optional)

The name of the container to stop and remove. Defaults to kbs-trustee-test.

=back

This function stops the container and then force-removes it.
It is safe to call even if the container is not running.

=cut

trusteeStopKbsContainer() {
    local container_name=${1:-"kbs-trustee-test"}

    rlRun "podman stop ${container_name} 2>/dev/null || true" 0,1 "Stop KBS container"
    rlRun "podman rm -f ${container_name} 2>/dev/null || true" 0,1 "Remove KBS container"
}

true <<'=cut'
=pod

=head2 trusteeStartPackagedKbs

Starts the KBS server from the trustee-kbs RPM (/usr/bin/kbs) in the
background with a minimal pure-broker configuration and waits until it
accepts HTTP requests.

    trusteeStartPackagedKbs

The configuration file (C<kbs-config.toml> by default) and the
server log (C<kbs.log> by default) are created in the current
working directory, so the function should be called after the test
switched to its temporary directory. Any already running instance of
the packaged KBS server is stopped first to get a clean state. The
readiness probe also serves as a warm-up request, so memory baselines
measured right after a successful start already include the runtime
allocations of a processed request. When the server does not become
ready in time, or its process dies during startup, the started process
is cleaned up before the function reports the failure.

The server listens on C<SERVER_IP>:C<SERVER_PORT>. On success the PID
of the server is stored in the C<KBS_PID> variable (the same global
variable used by trusteeStartKbsServer) and the function returns 0.

=cut

trusteeStartPackagedKbs() {
    # Stop any leftover packaged KBS instance so the port is free
    trusteeStopPackagedKbs

    # Minimal pure-broker configuration, plain HTTP. No plugins and no
    # attestation service are configured: the HTTP API itself is
    # reachable and answers requests without them.
    cat > "${KBS_CONFIG}" <<EOF
[http_server]
insecure_http = true
sockets = ["${SERVER_IP}:${SERVER_PORT}"]

[admin]
insecure_api = true

[attestation_token]
insecure_key = true

# kbs creates this file at startup, keep it in the working directory so
# it stays writable on read-only systems (Image Mode /opt)
[policy_engine]
policy_path = "${PWD}/policy.rego"
EOF
    rlLog "Created KBS config ${KBS_CONFIG}"

    /usr/bin/kbs --config-file "${KBS_CONFIG}" &> "${KBS_LOG}" &
    KBS_PID=$!
    export KBS_PID

    if [[ ! -d "/proc/${KBS_PID}" ]]; then
        rlFail "packaged KBS server process is not running"
        return 1
    fi

    # Wait until the server answers HTTP requests - a live process alone
    # does not prove the API is serving. The shared probe helper still
    # fails fast on an RCAR protocol version mismatch; this flavor
    # cannot serve RCAR at all (no attestation service is configured:
    # every /kbs/v0/auth answers 404 PluginNotFound), so any HTTP
    # answer proves the API is serving here - the strict default of the
    # helper would reject the flavor's own steady state.
    local probe_url
    probe_url=$(__trusteeKbsProbeUrl "${KBS_CONFIG}")
    if ! __trusteeKbsWaitReady "${probe_url}" "[[ -d /proc/${KBS_PID} ]]" '[0-9]{3}'; then
        rlLog "=== packaged KBS server log ==="
        cat "${KBS_LOG}" || true
        if [[ ! -d "/proc/${KBS_PID}" ]]; then
            # Collect the reason the server died: the exit status reveals
            # the killing signal (128+N), kernel and audit messages reveal
            # SELinux denials or crashes that produce no output at all.
            wait "${KBS_PID}" 2>/dev/null
            local exit_code=$?
            rlLog "packaged KBS exit status: ${exit_code} (139=SIGSEGV, 132=SIGILL, 137=SIGKILL, 126=exec denied)"
            rlLog "=== recent kernel messages ==="
            dmesg 2>/dev/null | tail -15 || true
            rlLog "=== recent SELinux denials ==="
            ausearch -m AVC -ts recent 2>&1 | tail -15 || true
            rlFail "packaged KBS server process died during startup"
        else
            rlFail "packaged KBS server did not accept requests on ${probe_url} in time"
        fi
        # Clean up the nonresponsive process so it cannot keep the port
        # busy for the next test (also clears KBS_PID)
        trusteeStopPackagedKbs
        return 1
    fi
    rlLog "packaged KBS server started with PID ${KBS_PID}"
}

true <<'=cut'
=pod

=head2 trusteeStopPackagedKbs

Stops the KBS server started by trusteeStartPackagedKbs.

    trusteeStopPackagedKbs

Stops the process stored in C<KBS_PID> and then makes sure no
other instance of the packaged KBS server is left running, escalating
to SIGKILL when the server does not exit gracefully. After the server
is stopped the C<KBS_PID> variable is cleared so that later checks
cannot match a recycled PID of an unrelated process. It is safe to
call the function even when no server is running, so it can be used
directly in the cleanup phase.

=cut

trusteeStopPackagedKbs() {
    # Only signal the PID when it really belongs to the packaged KBS
    # binary, so an upstream server tracked in the same KBS_PID
    # variable survives this cleanup. Note: /proc/PID/cmdline separates
    # arguments with NUL bytes, they must be converted to spaces before
    # the pattern (which requires the trailing space so it cannot match
    # /usr/bin/kbs-client) can match.
    if [[ -n "${KBS_PID}" ]] && tr '\0' ' ' < "/proc/${KBS_PID}/cmdline" 2>/dev/null | grep -q '^/usr/bin/kbs '; then
        kill "${KBS_PID}" 2>/dev/null || true
    fi

    # Make sure no packaged KBS instance survives, even one not started
    # by us. The pattern is anchored and requires the trailing space so
    # it cannot match /usr/bin/kbs-client or unrelated command lines.
    pkill -f '^/usr/bin/kbs ' 2>/dev/null || true

    # Give the server a moment to exit, then force-kill it so a stuck
    # process cannot keep the port busy for the next test
    local attempt
    for attempt in 1 2 3 4 5; do
        pgrep -f '^/usr/bin/kbs ' &>/dev/null || break
        sleep 1
    done
    if pgrep -f '^/usr/bin/kbs ' &>/dev/null; then
        rlLog "packaged KBS server did not exit gracefully, forcing stop"
        pkill -9 -f '^/usr/bin/kbs ' 2>/dev/null || true
    fi

    # Forget the PID so later checks cannot match a recycled PID of an
    # unrelated process
    KBS_PID=""
    rlLog "packaged KBS server stopped"
}

true <<'=cut'
=pod

=head2 trusteeGetKbsVmPeak

Prints the peak virtual memory size of the running KBS server in KiB,
taken from the process stored in the C<KBS_PID> variable. Fails when
the PID is empty or its command line does not belong to a KBS binary,
so a stale or recycled PID cannot silently report the memory of an
unrelated process.

    trusteeGetKbsVmPeak

Works with any KBS server started by the library (trusteeStartKbsServer
or trusteeStartPackagedKbs). VmPeak keeps the high-water mark even
after memory is freed, so temporary allocations such as decoder buffers
are still visible after the requests that caused them finished.

=cut

trusteeGetKbsVmPeak() {
    # Guard against an empty, stale or recycled PID: without the
    # command line check a recycled PID would silently report the
    # memory of an unrelated process. The arguments in /proc/PID/cmdline
    # are NUL-separated, they must be converted to spaces first.
    if [[ -z "${KBS_PID}" ]] || ! tr '\0' ' ' < "/proc/${KBS_PID}/cmdline" 2>/dev/null | grep -Eq '^(/usr/bin/kbs|/usr/local/bin/kbs) '; then
        rlFail "trusteeGetKbsVmPeak: no running KBS server (KBS_PID='${KBS_PID}')"
        return 1
    fi
    awk '/^VmPeak:/ { print $2 }' /proc/${KBS_PID}/status
}

true <<'=cut'
=pod

=head2 trusteeKbsPostBody

Sends the given file as the body of a POST request to the HTTP API of
the running KBS server and prints the response body followed by
the HTTP status code on the last line.

    trusteeKbsPostBody BODY_FILE [CONTENT_ENCODING] [CONTENT_TYPE]

=over

=item BODY_FILE

Path of the file sent as the request body.

=item CONTENT_ENCODING

Optional value of the Content-Encoding request header (for example
C<br> or C<zstd>). When omitted the body is sent uncompressed.

=item CONTENT_TYPE

Optional value of the Content-Type request header. Tests exercising
body processing of JSON endpoints must set it to C<application/json>:
without a JSON content type actix-web extractors such as web::Json
reject the request with 415 before the payload (and therefore its
Content-Encoding decompression) is processed at all.

=back

The request targets /kbs/v0/auth on C<SERVER_IP>:C<SERVER_PORT> using
the scheme selected by C<HTTP_MODE> (C<http> by default; with C<https>
the certificate verification is skipped because tests use self-signed
certificates), so it works with any KBS server started by the library.
Requests bypass configured HTTP proxies. Without a configured
attestation service or plugins the endpoint answers with an error
status, but the request is still fully processed by the server HTTP
layer, which is what tests exercising the API itself need.

=cut

trusteeKbsPostBody() {
    local body_file="$1"
    local encoding="${2:-}"
    local content_type="${3:-}"

    # Fail explicitly when the body is missing: curl would exit with
    # code 26 and print no usable output for the caller to parse.
    # -e instead of -f so special files like /dev/null still work.
    if [[ ! -e "${body_file}" ]]; then
        rlFail "trusteeKbsPostBody: body file '${body_file}' not found"
        return 1
    fi

    local scheme="${HTTP_MODE:-http}"
    # --noproxy: the server is local, a configured HTTP proxy would
    # receive the request bodies instead of the KBS server
    local curl_args=(-s --noproxy '*' -w '\n%{http_code}' --max-time 10
        -X POST --data-binary @"${body_file}")
    if [[ "${scheme}" == "https" ]]; then
        # Tests use self-signed certificates, skip their verification
        curl_args+=(-k)
    fi
    if [[ -n "${encoding}" ]]; then
        curl_args+=(-H "Content-Encoding: ${encoding}")
    fi
    if [[ -n "${content_type}" ]]; then
        curl_args+=(-H "Content-Type: ${content_type}")
    fi

    curl "${curl_args[@]}" "${scheme}://${SERVER_IP}:${SERVER_PORT}/kbs/v0/auth"
}

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#   Initialization
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

#   Create $__INTERNAL_trusteeTmpDir directory

mkdir -p $__INTERNAL_trusteeTmpDir

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#   Verification
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
#   This is a verification callback which will be called by
#   rlImport after sourcing the library to make sure everything is
#   all right. It makes sense to perform a basic sanity test and
#   check that all required packages are installed. The function
#   should return 0 only when the library is ready to serve.

trusteeLibraryLoaded() {

    # Keep library-level dependencies aligned with Library/test-helpers/main.fmf.
    # Individual tests declare build, TPM, and container packages in their own metadata.
    local PACKAGES=(curl tar openssl)

    echo -e "\nInstall packages required by the library when missing."
    rpm -q "${PACKAGES[@]}" || yum -y install "${PACKAGES[@]}"

    if [ -n "$__INTERNAL_trusteeTmpDir" ]; then
        rlLogDebug "Library trustee/test-helpers loaded."
        # print trustee package versions
        echo -e "\nInstalled trustee RPMs"
        rpm -qa \*trustee\*
        return 0
    else
        rlLogError "Failed loading library trustee/test-helpers."
        return 1
    fi

}

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#   Authors
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

true <<'=cut'
=pod

=head1 AUTHORS

=over

=item *

Patrik Koncity <pkoncity@redhat.com>

=back

=cut

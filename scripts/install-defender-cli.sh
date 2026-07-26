#!/usr/bin/env bash
# Download the Defender CLI only when its caller supplies an expected SHA-256.

set -euo pipefail
umask 077

DEFENDER_CLI_URL="${DEFENDER_CLI_URL:-https://aka.ms/defender-cli_linux-x64}"
DEFENDER_CLI_SHA256="${DEFENDER_CLI_SHA256:?Set DEFENDER_CLI_SHA256 to the reviewed binary 64-character SHA-256 digest}"
DEFENDER_CLI_INSTALL_DIR="${DEFENDER_CLI_INSTALL_DIR:-${HOME}/.local/bin}"

fail() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }

for command in curl sha256sum install; do
  command -v "$command" >/dev/null 2>&1 || fail "required command is unavailable: $command"
done

[[ "$DEFENDER_CLI_URL" == https://* ]] || fail "DEFENDER_CLI_URL must use HTTPS"
[[ "${#DEFENDER_CLI_SHA256}" -eq 64 ]] || fail "DEFENDER_CLI_SHA256 must contain exactly 64 hexadecimal characters"
[[ "$DEFENDER_CLI_SHA256" != *[!0-9A-Fa-f]* ]] || fail "DEFENDER_CLI_SHA256 contains non-hexadecimal characters"
DEFENDER_CLI_SHA256="$(printf '%s' "$DEFENDER_CLI_SHA256" | tr 'A-F' 'a-f')"

mkdir -p -- "$DEFENDER_CLI_INSTALL_DIR"
[[ -d "$DEFENDER_CLI_INSTALL_DIR" && ! -L "$DEFENDER_CLI_INSTALL_DIR" ]] || \
  fail "install directory must be a real directory, not a symlink"
DESTINATION="$DEFENDER_CLI_INSTALL_DIR/defender"
[[ ! -L "$DESTINATION" ]] || fail "refusing to overwrite a symlinked destination"

TEMP_BINARY="$(mktemp)"
trap 'rm -f -- "$TEMP_BINARY"' EXIT
curl \
  --fail \
  --location \
  --silent \
  --show-error \
  --proto '=https' \
  --proto-redir '=https' \
  --tlsv1.2 \
  --output "$TEMP_BINARY" \
  "$DEFENDER_CLI_URL"

printf '%s  %s\n' "$DEFENDER_CLI_SHA256" "$TEMP_BINARY" | sha256sum --check --status || \
  fail "downloaded Defender CLI does not match DEFENDER_CLI_SHA256"
install -m 0755 "$TEMP_BINARY" "$DESTINATION"
printf 'Installed checksum-verified Defender CLI at %s\n' "$DESTINATION"

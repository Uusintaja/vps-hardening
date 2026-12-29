#!/usr/bin/env bash
# ==============================================================================
# plugins/30_docker_engine.sh - Batch 30 | required
# Docker Engine official repo (GPG fpr verified), 29.x pin, hardened daemon.json
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

PLUGIN_ID="30_docker_engine"
PLUGIN_BATCH="30"
PLUGIN_CRITICALITY="required"
PLUGIN_DESCRIPTION="Docker Engine >=29.10.2 (GPG fpr verified, 29.x pin) and hardened daemon.json"

cmd_meta() {
  cat <<EOF
PLUGIN_ID=${PLUGIN_ID}
PLUGIN_BATCH=${PLUGIN_BATCH}
PLUGIN_CRITICALITY=${PLUGIN_CRITICALITY}
PLUGIN_DESCRIPTION=${PLUGIN_DESCRIPTION}
EOF
}

verify_single_gpg_key() {
  local key_file="$1"
  local expected_fpr="$2"
  local colons pub_cnt primary_fpr
  colons="$(gpg --show-keys --with-colons "$key_file" 2>/dev/null || true)"
  pub_cnt="$(awk -F: '$1 == "pub" {c++} END {print c+0}' <<< "$colons")"
  if [[ "$pub_cnt" -ne 1 ]]; then
    err "Docker GPG keyring must contain exactly 1 primary public key (found ${pub_cnt})."
    return 1
  fi
  primary_fpr="$(awk -F: '
    $1 == "pub" { in_pub=1; next }
    in_pub && $1 == "fpr" { print $10; exit }
  ' <<< "$colons")"
  if [[ "$primary_fpr" != "$expected_fpr" ]]; then
    err "Docker GPG fingerprint mismatch! expected=${expected_fpr} actual=${primary_fpr:-none}"
    return 1
  fi
  return 0
}

cmd_apply() {
  # Fail-closed disk space precheck for / (>=1536 MiB) and /var (>=1024 MiB)
  local root_mb var_mb
  root_mb="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  var_mb="$(df -Pm /var 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  if [[ ! "$root_mb" =~ ^[0-9]+$ ]] || (( root_mb < 1536 )); then
    err "Insufficient free space on / (${root_mb:-unknown} MiB; need >= 1536 MiB)."
    exit 1
  fi
  if [[ ! "$var_mb" =~ ^[0-9]+$ ]] || (( var_mb < 1024 )); then
    err "Insufficient free space on /var (${var_mb:-unknown} MiB; need >= 1024 MiB)."
    exit 1
  fi

  install -m 0755 -d /etc/apt/keyrings
  local tmp_gpg=""
  tmp_gpg="$(umask 077; mktemp "/run/vps-harden-docker-gpg.$$.XXXXXX")"
  trap 'rm -f "${tmp_gpg:-}"' EXIT

  # Retry all transient TLS/connection-reset errors (curl: 35) cleanly (F-14)
  safe_timeout 60 curl -fsSL --retry 3 --retry-delay 2 --retry-all-errors --connect-timeout 10 --max-time 30 \
    https://download.docker.com/linux/debian/gpg -o "$tmp_gpg"

  local expected_fpr="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
  if ! verify_single_gpg_key "$tmp_gpg" "$expected_fpr"; then
    exit 1
  fi
  install -o root -g root -m 0644 "$tmp_gpg" /etc/apt/keyrings/docker.asc
  rm -f "$tmp_gpg"
  ok "Docker GPG single-key fingerprint verified and installed atomically"

  # shellcheck disable=SC1091
  source /etc/os-release
  cat <<EOF > /etc/apt/sources.list.d/docker.sources
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: ${VERSION_CODENAME}
Components: stable
Signed-By: /etc/apt/keyrings/docker.asc
EOF

  # Write or remove Docker 29.x pin BEFORE apt install (V4-P3-02)
  if [[ "${HARDEN_PIN_DOCKER_29:-1}" -eq 1 ]]; then
    cat <<'EOF' > /etc/apt/preferences.d/docker-major-pin
Package: docker-ce docker-ce-cli docker-ce-rootless-extras
Pin: version 5:29.*
Pin-Priority: 1001
EOF
    ok "Pinned Docker packages to 29.x series before installation"
  else
    rm -f /etc/apt/preferences.d/docker-major-pin
    info "HARDEN_PIN_DOCKER_29=0; ensured /etc/apt/preferences.d/docker-major-pin is removed"
  fi

  apt_retry update
  apt_retry install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

  install -d -m 0755 /etc/docker
  cat <<'EOF' > /etc/docker/daemon.json
{
  "bip": "172.17.0.1/16",
  "default-address-pools": [
    {
      "base": "172.18.0.0/16",
      "size": 24
    }
  ],
  "dns": ["172.17.0.1"],
  "ip": "127.0.0.1",
  "default-network-opts": {
    "bridge": {
      "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"
    }
  },
  "icc": false,
  "userns-remap": "default",
  "live-restore": true,
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOF
  jq . /etc/docker/daemon.json >/dev/null
  systemctl enable --now docker
  systemctl restart docker

  install -d -m 0750 /srv/compose /srv/data /srv/backups

  local installed_ver
  installed_ver="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
  info "Docker server version: ${installed_ver}"
  if ! dpkg --compare-versions "$installed_ver" ge "29.10.2" 2>/dev/null; then
    err "Docker server version '${installed_ver}' is below required baseline >= 29.10.2."
    exit 1
  fi
  if [[ "${HARDEN_PIN_DOCKER_29:-1}" -eq 1 && ! "$installed_ver" =~ ^29\. ]]; then
    err "Docker server version '${installed_ver}' does not match pinned 29.x series."
    exit 1
  fi
  ok "Docker Engine hardened and service running"
}

cmd_verify() {
  local detail_file="$1"
  local status="PASS"
  local notes=()
  local dver="missing" dsec="unknown"

  if [[ ! -f /etc/docker/daemon.json ]]; then
    status="NOT_APPLIED"
    notes+=("missing:daemon.json")
  else
    if [[ "$(svc_state docker.service)" != "active" ]]; then
      status="FAIL"; notes+=("docker!=active")
    fi
    if ! jq -e '.icc == false and ."userns-remap" == "default" and ."no-new-privileges" == true and ."live-restore" == true and .ip == "127.0.0.1"' /etc/docker/daemon.json >/dev/null 2>&1; then
      status="FAIL"; notes+=("daemon.json-flags-missing")
    fi
    if command -v docker >/dev/null 2>&1; then
      dver="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
      dsec="$(docker info -f '{{.SecurityOptions}}' 2>/dev/null || true)"
      if ! grep -q 'userns' <<< "$dsec"; then
        status="FAIL"; notes+=("live-userns-not-active")
      fi
      if ! grep -q 'apparmor' <<< "$dsec"; then
        status="FAIL"; notes+=("live-apparmor-not-active")
      fi
      if ! dpkg --compare-versions "$dver" ge "29.10.2" 2>/dev/null; then
        status="FAIL"; notes+=("docker-ver<29.10.2:${dver}")
      elif [[ -f /etc/apt/preferences.d/docker-major-pin && ! "$dver" =~ ^29\. ]]; then
        if [[ "$status" == "PASS" ]]; then status="DEGRADED"; fi
        notes+=("docker-ver!=29.x:${dver}")
      fi
    else
      status="FAIL"; notes+=("docker-bin-missing")
    fi
    local d perm
    for d in /srv/compose /srv/data /srv/backups; do
      perm="$(stat -c '%a' "$d" 2>/dev/null || echo missing)"
      if [[ "$perm" != "750" ]]; then
        status="FAIL"; notes+=("${d}:${perm}!=750")
      fi
    done
    # Ensure NO non-root user is in the docker group (prevents passwordless root bypass; F-14)
    if getent group docker >/dev/null 2>&1; then
      local dm
      local -a docker_members=()
      while IFS= read -r dm; do
        [[ -z "$dm" || "$dm" == "root" ]] && continue
        docker_members+=("$dm")
      done < <(getent group docker 2>/dev/null | awk -F: '{print $4}' | tr ',' '\n')
      if (( ${#docker_members[@]} > 0 )); then
        status="FAIL"; notes+=("non-root-in-docker-group:${docker_members[*]}")
      fi
    fi
  fi

  local summary="docker=${status} (ver=${dver})"
  (( ${#notes[@]} > 0 )) && summary="${summary} (${notes[*]})"

  write_detail_header "$detail_file" "$PLUGIN_ID" "$status" "$summary"
  {
    printf 'DOCKER_SERVICE=%s\n' "$(svc_state docker.service)"
    printf 'DOCKER_VERSION=%s\n' "$dver"
    printf 'SECURITY_OPTIONS=%s\n' "$dsec"
    stat -c '%a %n' /srv/compose /srv/data /srv/backups 2>&1 || true
    cat /etc/docker/daemon.json 2>/dev/null || true
  } >> "$detail_file"

  case "$status" in
    PASS)        return 0 ;;
    DEGRADED)    return 2 ;;
    NOT_APPLIED) return 3 ;;
    *)           return 1 ;;
  esac
}

case "${1:-}" in
  meta)   cmd_meta ;;
  apply)  cmd_apply ;;
  verify) cmd_verify "${2:?detail_file required}" ;;
  *) err "Usage: $0 {meta|apply|verify <detail_file>}"; exit 2 ;;
esac

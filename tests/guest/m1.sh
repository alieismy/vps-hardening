#!/usr/bin/env bash
# Guest side of the M1 VM tests (docs/verification-plan.md, VT-01 to VT-04 and
# the unhardened part of VT-50). Runs as root inside a disposable QEMU guest;
# tests/vm.py runs one phase per SSH session.

set -Eeuo pipefail
PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
LC_ALL=C
DEBIAN_FRONTEND=noninteractive
export PATH LC_ALL DEBIAN_FRONTEND

readonly BUNDLE=/opt/vh-bundle
readonly VH="$BUNDLE/bin/vps-hardening"
readonly KEYS=/opt/vh-keys
readonly EVIDENCE=/root/vh-evidence
# Never archived: the 3X-UI installer prints generated panel credentials here.
readonly PRIVATE=/root/vh-private
# Test fixture only: the provider baseline written by cloud-init, not a product override.
GUEST_SSH_PORT=22
if [ -r "$PRIVATE/ssh-port" ]; then read -r GUEST_SSH_PORT <"$PRIVATE/ssh-port"; fi
[[ "$GUEST_SSH_PORT" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$GUEST_SSH_PORT" -le 65535 ] || exit 1
readonly GUEST_SSH_PORT
GUEST_SSH_MODE=service
if [ -r "$PRIVATE/ssh-mode" ]; then read -r GUEST_SSH_MODE <"$PRIVATE/ssh-mode"; fi
case "$GUEST_SSH_MODE" in service|socket) ;; *) exit 1 ;; esac
readonly GUEST_SSH_MODE
readonly XUI_INSTALL_SHA256=9684bae4f769b2127fcceceb4f200045657381311867529e6ba76c6b58e2825d
# x-ui.sh of tag v3.10.2: install.sh fetches it from the tag as /usr/bin/x-ui,
# and the release archive carries the same file.
readonly XUI_SCRIPT_SHA256=3c7dabe7ea9edf0d950eff1caffbf203a1f8b52e98fc75e203372757f47998c0
# VO-1: the release archives x-ui-linux-<arch>.tar.gz of v3.10.2 have the
# SHA-256 GitHub lists as their asset digest (amd64 bfda7921984e7a72555c38d4
# e861c7a8b67b3686b658608937de99682f1452d0, arm64 a867c65ce52ad49f6504dd4c9c
# 395337dc92ba57ae478da4f1b7ddb624014ed5). install.sh deletes the archive
# after unpacking it, so the panel and Xray binaries taken from those archives
# are checked instead.
readonly XUI_BINARIES_AMD64='0748168b208efe544e4e800a9448923d75843aa0339a0a8cc31381d21b92b126  /usr/local/x-ui/x-ui
4cca4de3ab8c16b3803a70e9ebe0570d2a72480c716d89aa91603ec568bf0f44  /usr/local/x-ui/bin/xray-linux-amd64'
readonly XUI_BINARIES_ARM64='a59b5a19d9e972735e5af7ef75e23483a16716dc3cafd17d0efc55ce6bf3abac  /usr/local/x-ui/x-ui
fadf8d792889536a9410686f3d5c4df76ec7865b7aa2297495365759ffeb424c  /usr/local/x-ui/bin/xray-linux-arm64'

GOOD_ARGS=(--open 443/tcp --open 2096/tcp)
phase_dir=''

log() { printf '[+] %s\n' "$*"; }
fail() {
  printf '[x] %s\n' "$*" >&2
  exit 1
}

os_id() {
  sed -n 's/^ID=//p' /etc/os-release | tr -d '"'
}

default_user() {
  case "$(os_id)" in
    debian) printf 'debian\n' ;;
    ubuntu) printf 'ubuntu\n' ;;
    *) fail "unexpected guest OS: $(os_id)" ;;
  esac
}

# capture NAME CMD...: run CMD with stdin from /dev/null; keep output and status.
capture() {
  local name="$1" rc=0
  shift
  "$@" </dev/null >"$phase_dir/$name.out" 2>&1 || rc=$?
  printf '%s\n' "$rc" >"$phase_dir/$name.rc"
  log "$name: exit $rc"
  sed 's/^/    /' "$phase_dir/$name.out"
}

# on_tty CMD...: run CMD on a new pseudo-terminal, as apply requires. The only
# input is end of file, so a confirmation prompt, if reached, gets no answer.
on_tty() {
  timeout --kill-after=10 600 python3 -c '
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[1], sys.argv[1:])
os.write(fd, b"\x04")
while True:
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    sys.stdout.buffer.write(data)
sys.stdout.flush()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
' "$@"
}

expect_rc() {
  local got
  got="$(cat "$phase_dir/$1.rc")"
  [ "$got" = "$2" ] || fail "$1: exit status $got, expected $2"
}

# expect_report NAME LEVEL ID
expect_report() {
  grep -qE "^\[$2\] ${3//./\\.}( |$)" "$phase_dir/$1.out" || fail "$1: no [$2] $3 line"
}

expect_text() {
  grep -qF -- "$2" "$phase_dir/$1.out" || fail "$1: output lacks: $2"
}

expect_match() {
  grep -qE -- "$2" "$phase_dir/$1.out" || fail "$1: no line matches: $2"
}

expect_clean() {
  if grep -qF '内部错误' "$phase_dir/$1.out"; then
    fail "$1: internal error"
  fi
}

# Everything a read-only command must leave untouched (verification plan 4).
# Excluded, because other processes change them during a test: rule counters
# (the test's own SSH traffic) and the content of the 3X-UI database and of its
# metrics file, which the running panel writes on its own (the metrics file
# every minute).
snapshot() {
  local out="$phase_dir/snap-$1.txt" unit tool
  {
    echo '== /etc metadata'
    find /etc -xdev -printf '%M %u:%g %p -> %l\n' | sort || true
    echo '== /etc content'
    find /etc -xdev -type f -print0 | sort -z | xargs -0 -r sha256sum |
      grep -vE '  /etc/x-ui/(x-ui\.db(-wal|-shm)?|system_metrics\.gob)$' || true
    echo '== ssh keys'
    find /root/.ssh /home -xdev -path '*/.ssh/*' -type f -print0 | sort -z | xargs -0 -r sha256sum || true
    echo '== 3x-ui files'
    if [ -d /usr/local/x-ui ]; then
      find /usr/local/x-ui /usr/bin/x-ui -xdev -type f -print0 | sort -z | xargs -0 -r sha256sum || true
    fi
    echo '== nft'
    if command -v nft >/dev/null; then nft -s list ruleset || echo "nft exit $?"; fi
    for tool in iptables-save ip6tables-save; do
      echo "== $tool"
      if command -v "$tool" >/dev/null; then
        "$tool" | sed -E '/^#/d; s/\[[0-9]+:[0-9]+\]//' || echo "$tool exit $?"
      fi
    done
    echo '== ufw'
    if command -v ufw >/dev/null; then ufw status verbose || echo "ufw exit $?"; fi
    echo '== unit files'
    systemctl list-unit-files --no-legend --no-pager | grep -vE '\.scope[[:space:]]' || true
    echo '== unit states'
    for unit in ssh.service ssh.socket ufw.service fail2ban.service nftables.service apt-daily.timer \
      apt-daily-upgrade.timer unattended-upgrades.service x-ui.service docker.service; do
      printf '%s %s %s\n' "$unit" "$(systemctl is-enabled "$unit" 2>/dev/null || true)" \
        "$(systemctl is-active "$unit" 2>/dev/null || true)"
    done
    echo '== packages'
    dpkg-query -W -f '${Package}:${Architecture} ${Version} ${db:Status-Abbrev}\n'
    echo '== tool state'
    ls -ld /var/lib/vps-hardening 2>&1 || true
  } >"$out" 2>&1
}

same_snapshot() {
  if ! diff -u "$phase_dir/snap-$1.txt" "$phase_dir/snap-$2.txt" >"$phase_dir/snap-$1-$2.diff"; then
    cat "$phase_dir/snap-$1-$2.diff"
    fail "state changed between $1 and $2"
  fi
  log "state unchanged between $1 and $2"
}

apt_busy() {
  local locks name
  # One name per call: pgrep -x rejects patterns longer than 15 characters.
  for name in apt apt-get aptitude dpkg apt.systemd.dai; do
    pgrep -x -- "$name" >/dev/null && return 0
  done
  pgrep -f '^/usr/bin/python3 /usr/bin/unattended-upgrade( |$)' >/dev/null && return 0
  locks="$(lslocks -n -o PATH 2>/dev/null)" || locks=''
  grep -qE '^/var/(lib/dpkg/lock(-frontend)?|lib/apt/lists/lock|cache/apt/archives/lock)$' <<<"$locks"
}

# Wait for first-boot work, then keep the APT timers from starting package
# runs during a test. Stopping a timer is runtime only; it stays enabled.
settle() {
  local rc=0 deadline
  cloud-init status --wait >/dev/null 2>&1 || rc=$?
  case "$rc" in
    0 | 2) ;;
    *) fail "cloud-init status $rc" ;;
  esac
  systemctl stop apt-daily.timer apt-daily-upgrade.timer
  deadline=$((SECONDS + 1200))
  while apt_busy; do
    [ "$SECONDS" -lt "$deadline" ] || fail 'package manager still busy after 20 minutes'
    sleep 5
  done
}

# Package indexes without translations, AppStream or command-not-found data,
# which make a full update far slower under TCG emulation.
reduced_update() {
  local opts=(-o Acquire::Languages=none) target dump
  dump="$(apt-config dump)"
  for target in DEP-11 DEP-11-icons-small DEP-11-icons DEP-11-icons-hidpi CNF; do
    if grep -q "^Acquire::IndexTargets::deb::$target::MetaKey " <<<"$dump"; then
      opts+=(-o "Acquire::IndexTargets::deb::$target::DefaultEnabled=false")
    fi
  done
  log "apt-get ${opts[*]} update"
  apt-get -q "${opts[@]}" update
}

install_packages() {
  apt-get -q install -y "$@"
}

record_platform() {
  local pkg
  {
    cat /etc/os-release
    uname -a
    for pkg in openssh-server sudo ufw fail2ban nftables unattended-upgrades cloud-init systemd util-linux; do
      dpkg-query -W -f '${Package} ${Version} ${db:Status-Abbrev}\n' "$pkg" 2>/dev/null || echo "$pkg not installed"
    done
    ls -l /etc/ssh/sshd_config.d/
  } >"$phase_dir/platform.txt"
  cat "$phase_dir/platform.txt"
}

make_keys() {
  rm -rf "$KEYS"
  install -d -m 0755 "$KEYS"
  ssh-keygen -q -t ed25519 -N '' -C vh-test-ed25519 -f "$PRIVATE/ed25519"
  ssh-keygen -q -t rsa -b 3072 -N '' -C vh-test-rsa -f "$PRIVATE/rsa"
  install -m 0644 "$PRIVATE/ed25519.pub" "$KEYS/ed25519.pub"
  install -m 0644 "$PRIVATE/rsa.pub" "$KEYS/rsa.pub"
  cat "$KEYS/ed25519.pub" "$KEYS/rsa.pub" >"$KEYS/both.pub"
  printf 'command="true" %s\n' "$(cat "$KEYS/ed25519.pub")" >"$KEYS/options.pub"
  printf 'ssh-ed25519 AAAAnotakey vh-test-invalid\n' >"$KEYS/invalid.pub"
  printf '# only a comment\n\n' >"$KEYS/comments.pub"
  chmod 0644 "$KEYS"/*.pub
}

# The "typical worst-case new host" of verification plan 3.2.
assert_ssh_mode() {
  local mode="${1:-$GUEST_SSH_MODE}"
  if [ "$mode" = socket ]; then
    systemctl is-active --quiet ssh.socket || fail "fixture requires active ssh.socket"
  else
    ! systemctl is-active --quiet ssh.socket || fail "service fixture unexpectedly has active ssh.socket"
    systemctl is-active --quiet ssh.service || fail "fixture requires active ssh.service"
  fi
}

check_profile() {
  local user
  user="$(default_user)"
  assert_ssh_mode
  [ -s /root/.ssh/authorized_keys ] || fail 'profile: root has no authorized key'
  if grep -q '^[^#]*command=' /root/.ssh/authorized_keys; then
    fail 'profile: root key is restricted'
  fi
  [ "$(passwd -S root | awk '{print $2}')" = P ] || fail 'profile: root has no password'
  [ -s "/home/$user/.ssh/authorized_keys" ] || fail "profile: $user has no authorized key"
  # Already root: sudo only lists the other account's rules.
  # shellcheck disable=SC2024
  sudo -n -l -U "$user" >"$phase_dir/profile-sudo.txt"
  grep -q NOPASSWD "$phase_dir/profile-sudo.txt" || fail "profile: $user lacks password-less sudo"
  grep -qx 'PasswordAuthentication yes' /etc/ssh/sshd_config.d/50-cloud-init.conf ||
    fail 'profile: 50-cloud-init.conf does not enable passwords'
  /usr/sbin/sshd -T -C user=root,host=profile.invalid,addr=192.0.2.1 >"$phase_dir/profile-sshd.txt"
  grep -qx 'passwordauthentication yes' "$phase_dir/profile-sshd.txt" ||
    fail 'profile: sshd does not accept passwords'
  log "profile: root key and password, $user key and password-less sudo, password logins enabled"
}

phase_prepare() {
  install -d -m 0700 "$PRIVATE"
  settle
  # Debian 13's apt-listchanges.service disables its own hourly timer after
  # its first run (ExecStartPost=systemctl disable apt-listchanges.timer), so
  # a snapshot across an hour boundary saw a unit file change no command
  # under test made (run 44886404819, VT-63). Take that step up front.
  if systemctl cat apt-listchanges.timer >/dev/null 2>&1; then
    systemctl disable --now apt-listchanges.timer
  fi
  reduced_update
  record_platform
  make_keys
}

# VT-01 and the unhardened part of VT-50.
phase_matrix() {
  local id
  settle
  check_profile

  snapshot vt01-before
  capture vt01-preflight "$VH" preflight "${GOOD_ARGS[@]}"
  snapshot vt01-after
  same_snapshot vt01-before vt01-after
  expect_rc vt01-preflight 0
  expect_clean vt01-preflight
  expect_report vt01-preflight PASS root.keys
  expect_report vt01-preflight PASS sshd.root-login
  expect_report vt01-preflight PASS sshd.loginuid
  expect_report vt01-preflight PASS reboot.required
  expect_report vt01-preflight PASS new-host.firewall
  # nft is absent from the Debian images; the Ubuntu image has no tables.
  case "$(os_id)" in
    debian) expect_report vt01-preflight SKIP new-host.nft ;;
    ubuntu) expect_report vt01-preflight PASS new-host.nft ;;
  esac

  # Requirement D43: a pending reboot only warns. Without --open, UFW is to
  # allow P/tcp only (requirement D41).
  touch /var/run/reboot-required
  snapshot vt01-reboot-before
  capture vt01-reboot "$VH" preflight
  snapshot vt01-reboot-after
  rm -f /var/run/reboot-required
  same_snapshot vt01-reboot-before vt01-reboot-after
  expect_rc vt01-reboot 0
  expect_clean vt01-reboot
  expect_report vt01-reboot WARN reboot.required
  expect_report vt01-reboot PASS inputs.open

  snapshot vt50-before
  capture vt50-verify "$VH" verify
  snapshot vt50-after
  same_snapshot vt50-before vt50-after
  expect_rc vt50-verify 1
  expect_clean vt50-verify
  for id in state ssh.passwordauthentication accounts.nopasswd f2b.installed; do
    expect_report vt50-verify FAIL "$id"
  done
  # UFW is absent from the Debian images and inactive on the Ubuntu image.
  case "$(os_id)" in
    debian) expect_report vt50-verify FAIL ufw.installed ;;
    ubuntu) expect_report vt50-verify FAIL ufw.active ;;
  esac
  # The images already default to PermitRootLogin prohibit-password.
  expect_report vt50-verify SKIP ssh.port
  expect_report vt50-verify SKIP ssh.listen
  for id in ssh.permitrootlogin root.keys ssh.pubkey nft.service boundary.container boundary.xui-bbr; do
    expect_report vt50-verify PASS "$id"
  done
}

hold_dpkg_lock() {
  rm -f "$PRIVATE/locked"
  python3 -c '
import fcntl, os, sys, time
fd = os.open("/var/lib/dpkg/lock-frontend", os.O_RDWR)
fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
open(sys.argv[1], "w").close()
time.sleep(300)
' "$PRIVATE/locked" &
  lock_pid=$!
  for _ in $(seq 50); do
    [ -e "$PRIVATE/locked" ] && return 0
    sleep 0.2
  done
  fail 'could not take the dpkg frontend lock'
}

release_dpkg_lock() {
  kill "$lock_pid"
  wait "$lock_pid" 2>/dev/null || true
}

# input_case NAME STATUS TEXT ARGS...
input_case() {
  local name="vt04-$1" want="$2" text="$3"
  shift 3
  capture "$name" "$VH" "$@"
  expect_rc "$name" "$want"
  [ -z "$text" ] || expect_text "$name" "$text"
  expect_clean "$name"
}

# root_keys_case NAME FILE STATUS TEXT: preflight with FILE in place of root's
# authorized_keys, visible only in a private mount namespace.
root_keys_case() {
  local name="$1"
  # shellcheck disable=SC2016
  capture "$name" unshare --mount --propagation private -- \
    sh -c 'mount --bind "$1" /root/.ssh/authorized_keys && shift && exec "$@"' sh "$2" \
    "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc "$name" "$3"
  expect_text "$name" "$4"
  expect_clean "$name"
}

# bound FILE TARGET CMD...: run CMD with FILE over TARGET, visible only in a
# private mount namespace.
bound() {
  # shellcheck disable=SC2016
  unshare --mount --propagation private -- sh -c 'mount --bind "$1" "$2" && shift 2 && exec "$@"' sh "$@"
}

# match_files: a copy of the main sshd config and one of the drop-in directory,
# each with a Match block that enables passwords for one source range (FR-04).
match_files() {
  rm -rf "$PRIVATE/sshd_config.d"
  cp /etc/ssh/sshd_config "$PRIVATE/sshd_config"
  cp -a /etc/ssh/sshd_config.d "$PRIVATE/sshd_config.d"
  printf 'Match Address 198.51.100.0/24\n    PasswordAuthentication yes\n' |
    tee -a "$PRIVATE/sshd_config" >"$PRIVATE/sshd_config.d/99-match.conf"
}

# quoted_files: two more copies of the main sshd config, written with sshd's
# quoting rules. In the first the drop-in Include is quoted, and two Includes
# name files with a Match block under a directory with a blank, one quoted and
# one with the blank escaped. The second opens a Match block with a quoted
# keyword. sshd reads all of these the same as the plain forms. Passwords are
# already on before hardening (50-cloud-init.conf), so each block also sets
# its own MaxAuthTries as a marker that shows whether sshd applied it.
quoted_files() {
  local dir="$PRIVATE/match dir"
  rm -rf "$dir"
  install -d -m 0755 "$dir"
  printf 'Match Address 198.51.100.0/25\n    PasswordAuthentication yes\n    MaxAuthTries 2\n' >"$dir/10-quoted.conf"
  printf 'Match Address 198.51.100.128/25\n    PasswordAuthentication yes\n    MaxAuthTries 3\n' >"$dir/20-escaped.conf"
  sed 's|^Include /etc/ssh/sshd_config\.d/\*\.conf$|Include "/etc/ssh/sshd_config.d/*.conf"|' \
    /etc/ssh/sshd_config >"$PRIVATE/sshd_config-quoted"
  grep -qxF 'Include "/etc/ssh/sshd_config.d/*.conf"' "$PRIVATE/sshd_config-quoted" ||
    fail 'could not quote the drop-in Include'
  printf 'Include "%s/10-quoted.conf"\nInclude %s/20-escaped.conf\n' "$dir" "${dir// /\\ }" >>"$PRIVATE/sshd_config-quoted"
  cp /etc/ssh/sshd_config "$PRIVATE/sshd_config-keyword"
  printf '"Match" Address 198.51.100.0/24\n    PasswordAuthentication yes\n    MaxAuthTries 4\n' >>"$PRIVATE/sshd_config-keyword"
}

# The block one provider's fresh Debian 13 image has before the drop-in Include
# (docs/troubleshooting.md), plus a DenyUsers line (requirements D108). The
# values are the drop-in's own, one of them through an alias; sshd appends
# DenyUsers lines.
readonly INCLUDE_BLOCK=(
  '# cloud-init-hardening-top (sshd first-match-wins; keep at top)'
  'PasswordAuthentication no'
  'PermitRootLogin prohibit-password'
  'PubkeyAuthentication yes'
  'KbdInteractiveAuthentication no'
  'ChallengeResponseAuthentication no'
  'UseDNS no'
  'DenyUsers vh-nobody'
)
readonly INCLUDE_SAME='PasswordAuthentication no；PermitRootLogin prohibit-password；PubkeyAuthentication yes；KbdInteractiveAuthentication no；ChallengeResponseAuthentication no'

# include_files: copies of the main sshd config with lines before the drop-in
# Include (requirements D108): INCLUDE_BLOCK; a different value; an alias with
# a different value. Also two copies of the drop-in directory with a drop-in
# that sorts before the tool's: the same values; a different value through an
# alias.
include_files() {
  local name
  printf '%s\n' "${INCLUDE_BLOCK[@]}" | cat - /etc/ssh/sshd_config >"$PRIVATE/sshd_config-same"
  printf 'PasswordAuthentication yes\n' | cat - /etc/ssh/sshd_config >"$PRIVATE/sshd_config-differs"
  printf 'ChallengeResponseAuthentication yes\n' | cat - /etc/ssh/sshd_config >"$PRIVATE/sshd_config-alias"
  for name in same differs; do
    rm -rf "$PRIVATE/sshd_config.d-$name"
    cp -a /etc/ssh/sshd_config.d "$PRIVATE/sshd_config.d-$name"
  done
  printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' >"$PRIVATE/sshd_config.d-same/00-early.conf"
  printf 'ChallengeResponseAuthentication yes\n' >"$PRIVATE/sshd_config.d-differs/00-early.conf"
}

# sshd_value_with FILE TARGET KEYWORD: the value sshd takes for KEYWORD as root,
# with FILE over TARGET.
sshd_value_with() {
  local out
  out="$(bound "$1" "$2" /usr/sbin/sshd -T -C "user=root,host=vps-hardening.invalid,addr=192.0.2.1,laddr=192.0.2.2,lport=$GUEST_SSH_PORT")" &&
    awk -v key="$3" '$1 == key { print $2 }' <<<"$out"
}

# sshd_max_auth_tries FILE ADDR: MaxAuthTries as sshd evaluates it for a
# connection from ADDR, with FILE over the main sshd config.
sshd_max_auth_tries() {
  local out
  out="$(bound "$1" /etc/ssh/sshd_config /usr/sbin/sshd -T -C "user=root,host=vps-hardening.invalid,addr=$2,laddr=192.0.2.2,lport=$GUEST_SSH_PORT")" &&
    awk '$1 == "maxauthtries" { print $2 }' <<<"$out"
}

# apply_refused NAME ID [FILE TARGET]: apply on a pseudo-terminal, with FILE
# over TARGET in a private mount namespace if given. Preflight must stop it,
# with ID failing, before the confirmation prompt (VT-02, VT-03).
apply_refused() {
  local name="$1" id="$2" prefix=()
  if [ "$#" -gt 2 ]; then
    # shellcheck disable=SC2016
    prefix=(unshare --mount --propagation private -- sh -c 'mount --bind "$1" "$2" && shift 2 && exec "$@"' sh "$3" "$4")
  fi
  capture "$name" on_tty "${prefix[@]}" "$VH" apply "${GOOD_ARGS[@]}"
  expect_rc "$name" 1
  expect_report "$name" FAIL "$id"
  expect_text "$name" '预检有不符合项，未做任何变更'
  expect_clean "$name"
}

# VT-02 and VT-04.
phase_negative() {
  settle
  check_profile
  snapshot negative-before

  capture vt02-nonroot-preflight runuser -u nobody -- "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-nonroot-preflight 1
  expect_report vt02-nonroot-preflight FAIL root
  capture vt02-nonroot-verify runuser -u nobody -- "$VH" verify
  expect_rc vt02-nonroot-verify 1
  expect_report vt02-nonroot-verify FAIL root
  capture vt02-nonroot-apply on_tty runuser -u nobody -- "$VH" apply "${GOOD_ARGS[@]}"
  expect_rc vt02-nonroot-apply 1
  expect_report vt02-nonroot-apply FAIL root

  # The fake os-release is visible only in a private mount namespace.
  printf 'PRETTY_NAME="Debian GNU/Linux 11 (bullseye)"\nID=debian\nVERSION_ID="11"\n' >"$PRIVATE/os-release"
  # shellcheck disable=SC2016
  capture vt02-release unshare --mount --propagation private -- \
    sh -c 'mount --bind "$1" /etc/os-release && shift && exec "$@"' sh "$PRIVATE/os-release" \
    "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-release 1
  expect_report vt02-release FAIL platform
  expect_text vt02-release 'Debian GNU/Linux 11'
  apply_refused vt02-release-apply platform "$PRIVATE/os-release" /etc/os-release

  root_keys_case vt02-rootkey-none "$KEYS/comments.pub" 1 'root 的 authorized_keys 中没有公钥'
  expect_report vt02-rootkey-none FAIL root.keys
  root_keys_case vt02-rootkey-options "$KEYS/options.pub" 1 'root 没有可用的公钥：1 行带选项'
  expect_report vt02-rootkey-options FAIL root.keys
  root_keys_case vt02-rootkey-invalid "$KEYS/invalid.pub" 1 'root 没有可用的公钥：1 行'
  expect_report vt02-rootkey-invalid FAIL root.keys
  apply_refused vt02-rootkey-apply root.keys "$KEYS/options.pub" /root/.ssh/authorized_keys

  hold_dpkg_lock
  capture vt02-aptlock "$VH" preflight "${GOOD_ARGS[@]}"
  apply_refused vt02-aptlock-apply apt.idle
  release_dpkg_lock
  expect_rc vt02-aptlock 1
  expect_report vt02-aptlock FAIL apt.idle

  # A dpkg process between lock acquisitions holds no lock; its name must count.
  install -m 0755 "$(command -v sleep)" "$PRIVATE/dpkg"
  "$PRIVATE/dpkg" 300 &
  dpkg_pid=$!
  capture vt02-dpkgproc "$VH" preflight "${GOOD_ARGS[@]}"
  kill "$dpkg_pid"
  wait "$dpkg_pid" 2>/dev/null || true
  expect_rc vt02-dpkgproc 1
  expect_report vt02-dpkgproc FAIL apt.idle

  input_case panel-ssh 2 "面板端口不能是 $GUEST_SSH_PORT" preflight --panel-port "$GUEST_SSH_PORT"
  input_case panel-zero 2 '面板端口不合法' preflight --panel-port 0
  input_case panel-high 2 '面板端口不合法' preflight --panel-port 65536
  input_case open-panel 2 '与面板端口相同' preflight --open 2053/tcp
  input_case open-ssh 2 "公开端口不能是 $GUEST_SSH_PORT" preflight --open "$GUEST_SSH_PORT/tcp"
  input_case open-zero 2 '公开端口格式不合法' preflight --open 0/tcp
  input_case open-high 2 '公开端口超出范围' preflight --open 65536/udp
  input_case open-noproto 2 '公开端口格式不合法' preflight --open 443
  input_case open-dup 2 '公开端口重复' preflight --open 443/tcp --open 443/tcp
  # D14 bans 80/tcp only.
  input_case open-80 2 '公开端口不能是 80/tcp' preflight --open 80/tcp
  input_case open-80-udp 0 '公开端口：80/udp' preflight --open 80/udp
  capture vt04-open-80-apply on_tty "$VH" apply --open 80/tcp
  expect_rc vt04-open-80-apply 2
  expect_text vt04-open-80-apply '公开端口不能是 80/tcp'
  expect_clean vt04-open-80-apply
  # Options removed by requirements D22 and D23 must not be silently ignored.
  input_case removed-option 2 '未知参数：--maxretry' preflight --maxretry 5
  input_case timeout-2 2 '--confirm-timeout 应为' preflight --confirm-timeout 2
  input_case timeout-61 2 '--confirm-timeout 应为' preflight --confirm-timeout 61
  input_case timeout-3 0 '确认时限：3 分钟' preflight --confirm-timeout 3
  input_case timeout-60 0 '确认时限：60 分钟' preflight --confirm-timeout 60
  root_keys_case vt04-rootkey-both "$KEYS/both.pub" 0 'root 有 2 把可用的公钥'
  expect_match vt04-rootkey-both '^\[INFO\] root\.key +ssh-ed25519 SHA256:'
  expect_match vt04-rootkey-both '^\[INFO\] root\.key +ssh-rsa SHA256:'
  input_case not-tty 2 '必须在交互终端中运行' apply "${GOOD_ARGS[@]}"

  match_files
  capture vt02-match bound "$PRIVATE/sshd_config" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-match 1
  expect_report vt02-match FAIL sshd.match
  expect_report vt02-match PASS sshd.include
  expect_clean vt02-match
  apply_refused vt02-match-apply sshd.match "$PRIVATE/sshd_config.d" /etc/ssh/sshd_config.d

  # sshd applies each block to its own range and not to the placeholder
  # connection. Only the two included files have a Match block; the quoted
  # drop-in Include still comes first.
  quoted_files
  [ "$(sshd_max_auth_tries "$PRIVATE/sshd_config-quoted" 198.51.100.1)" = 2 ] || fail 'sshd does not read the quoted Include'
  [ "$(sshd_max_auth_tries "$PRIVATE/sshd_config-quoted" 198.51.100.129)" = 3 ] || fail 'sshd does not read the escaped Include'
  [ "$(sshd_max_auth_tries "$PRIVATE/sshd_config-keyword" 198.51.100.1)" = 4 ] || fail 'sshd does not read the quoted keyword'
  tries="$(sshd_max_auth_tries "$PRIVATE/sshd_config-quoted" 192.0.2.1)"
  [ -n "$tries" ] && [ "$tries" != 2 ] && [ "$tries" != 3 ] || fail "the placeholder connection gets MaxAuthTries $tries"
  log "sshd applies the quoted and escaped Includes and the quoted keyword; MaxAuthTries $tries for the placeholder"
  capture vt02-match-quoted bound "$PRIVATE/sshd_config-quoted" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-match-quoted 1
  expect_match vt02-match-quoted "^\[FAIL\] sshd\.match +$PRIVATE/match dir/10-quoted\.conf、$PRIVATE/match dir/20-escaped\.conf 中有 Match 块"
  expect_report vt02-match-quoted PASS sshd.include
  expect_clean vt02-match-quoted
  capture vt02-match-keyword bound "$PRIVATE/sshd_config-keyword" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-match-keyword 1
  expect_match vt02-match-keyword '^\[FAIL\] sshd\.match +/etc/ssh/sshd_config 中有 Match 块'
  expect_clean vt02-match-keyword

  # Requirements D108: a line read before the drop-in counts only when its
  # value differs from the drop-in's. sshd itself confirms what it takes: the
  # block's values, and the alias for kbdinteractiveauthentication.
  include_files
  [ "$(sshd_value_with "$PRIVATE/sshd_config-same" /etc/ssh/sshd_config passwordauthentication)" = no ] ||
    fail 'sshd does not take PasswordAuthentication from the block before the Include'
  [ "$(sshd_value_with "$PRIVATE/sshd_config-alias" /etc/ssh/sshd_config kbdinteractiveauthentication)" = yes ] ||
    fail 'sshd does not take ChallengeResponseAuthentication as kbdinteractiveauthentication'
  [ "$(sshd_value_with "$PRIVATE/sshd_config.d-differs" /etc/ssh/sshd_config.d kbdinteractiveauthentication)" = yes ] ||
    fail 'sshd does not take the alias from the early drop-in'
  log 'sshd takes the values before the drop-in Include and the ChallengeResponseAuthentication alias'
  capture vt02-include-same bound "$PRIVATE/sshd_config-same" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-include-same 0
  expect_report vt02-include-same PASS sshd.include
  expect_text vt02-include-same "之前设置的受管选项与本工具片段的取值相同（$INCLUDE_SAME）"
  expect_clean vt02-include-same
  capture vt02-include-differs bound "$PRIVATE/sshd_config-differs" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-include-differs 1
  expect_report vt02-include-differs FAIL sshd.include
  expect_text vt02-include-differs '取值与本工具片段不同的受管选项（PasswordAuthentication yes）'
  expect_clean vt02-include-differs
  apply_refused vt02-include-apply sshd.include "$PRIVATE/sshd_config-differs" /etc/ssh/sshd_config
  capture vt02-include-alias bound "$PRIVATE/sshd_config-alias" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-include-alias 1
  expect_report vt02-include-alias FAIL sshd.include
  expect_text vt02-include-alias '取值与本工具片段不同的受管选项（ChallengeResponseAuthentication yes）'
  expect_clean vt02-include-alias
  capture vt02-dropin-same bound "$PRIVATE/sshd_config.d-same" /etc/ssh/sshd_config.d "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-dropin-same 0
  expect_text vt02-dropin-same '00-early.conf 排在 00-vps-hardening.conf 之前，设置的受管选项与本工具片段的取值相同'
  expect_clean vt02-dropin-same
  capture vt02-dropin-differs bound "$PRIVATE/sshd_config.d-differs" /etc/ssh/sshd_config.d "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-dropin-differs 1
  expect_report vt02-dropin-differs FAIL sshd.dropin-order
  expect_text vt02-dropin-differs '00-early.conf 排在 00-vps-hardening.conf 之前，有 Match 或取值与本工具片段不同的受管选项'
  expect_clean vt02-dropin-differs

  # Root stays the only login after apply, so sshd must not refuse it; and
  # confirm needs the login session ID that pam_loginuid sets.
  allow_user="$(default_user)"
  cp /etc/ssh/sshd_config "$PRIVATE/sshd_config-allow"
  printf 'AllowUsers %s\n' "$allow_user" >>"$PRIVATE/sshd_config-allow"
  capture vt02-root-login bound "$PRIVATE/sshd_config-allow" /etc/ssh/sshd_config "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-root-login 1
  expect_report vt02-root-login FAIL sshd.root-login
  expect_report vt02-root-login PASS sshd.loginuid
  expect_clean vt02-root-login
  grep -v pam_loginuid /etc/pam.d/sshd >"$PRIVATE/pam-sshd"
  capture vt02-loginuid bound "$PRIVATE/pam-sshd" /etc/pam.d/sshd "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-loginuid 1
  expect_report vt02-loginuid FAIL sshd.loginuid
  expect_report vt02-loginuid PASS sshd.root-login
  expect_clean vt02-loginuid

  # Requirements D68: another firewall service beside UFW (a transient unit
  # under firewalld's name), and a table of its own where nft is installed.
  systemd-run --quiet --unit firewalld --remain-after-exit /bin/true
  if command -v nft >/dev/null; then nft add table inet vh-negative; fi
  capture vt02-firewall "$VH" preflight "${GOOD_ARGS[@]}"
  apply_refused vt02-firewall-apply new-host.firewall
  systemctl stop firewalld.service
  if command -v nft >/dev/null; then nft delete table inet vh-negative; fi
  expect_rc vt02-firewall 1
  expect_report vt02-firewall FAIL new-host.firewall
  if command -v nft >/dev/null; then
    expect_report vt02-firewall WARN new-host.nft
  else
    expect_report vt02-firewall SKIP new-host.nft
  fi
  expect_clean vt02-firewall
  # Requirements D69: a kernel booted with ipv6.disable=1, as its module
  # parameter shows it.
  printf '1\n' >"$PRIVATE/ipv6-disable"
  capture vt02-ipv6 bound "$PRIVATE/ipv6-disable" /sys/module/ipv6/parameters/disable "$VH" preflight "${GOOD_ARGS[@]}"
  expect_rc vt02-ipv6 1
  expect_report vt02-ipv6 FAIL platform.ipv6
  expect_clean vt02-ipv6
  apply_refused vt02-ipv6-apply platform.ipv6 "$PRIVATE/ipv6-disable" /sys/module/ipv6/parameters/disable

  snapshot negative-after
  same_snapshot negative-before negative-after
}

# existing_host_case SCENARIO ID [FILE TARGET], VT-03: preflight and apply on an
# existing host (S1 to S4) refuse without changes, with FILE over TARGET in a
# private mount namespace if given.
existing_host_case() {
  local scenario="$1" name="vt03-$1" id="$2" prefix=()
  shift 2
  [ "$#" -eq 0 ] || prefix=(bound "$1" "$2")
  settle
  snapshot "$scenario-before"
  capture "$name" "${prefix[@]}" "$VH" preflight "${GOOD_ARGS[@]}"
  apply_refused "$name-apply" "$id" "$@"
  expect_text "$name-apply" '存量主机不在支持范围内'
  snapshot "$scenario-after"
  same_snapshot "$scenario-before" "$scenario-after"
  expect_rc "$name" 1
  expect_report "$name" FAIL "$id"
  expect_text "$name" '存量主机不在支持范围内'
  expect_clean "$name"
}

# 3X-UI v3.10.2 installed the way vps-proxy-setup will (verification plan 3.5).
install_xui_fixture() {
  local dir="$BUNDLE/fixtures/3x-ui" rc=0 binaries
  printf '%s  %s\n' "$XUI_INSTALL_SHA256" "$dir/install.sh" | sha256sum -c -
  XUI_NONINTERACTIVE=1 XUI_SSL_MODE=none XUI_ENABLE_FAIL2BAN=false XUI_PANEL_PORT=2053 \
    bash "$dir/install.sh" v3.10.2 </dev/null >"$PRIVATE/xui-install.log" 2>&1 || rc=$?
  # Lines that could carry the generated panel credentials stay private.
  grep -viE 'user|pass|token|path|url|http' "$PRIVATE/xui-install.log" | tail -n 40 >"$phase_dir/xui-install-tail.log" || true
  [ "$rc" -eq 0 ] || {
    cat "$phase_dir/xui-install-tail.log"
    fail "3X-UI install.sh exit $rc"
  }
  case "$(dpkg --print-architecture)" in
    amd64) binaries="$XUI_BINARIES_AMD64" ;;
    arm64) binaries="$XUI_BINARIES_ARM64" ;;
    *) fail "no 3X-UI release digests for $(dpkg --print-architecture)" ;;
  esac
  printf '%s\n%s  %s\n%s  %s\n' "$binaries" "$XUI_SCRIPT_SHA256" /usr/local/x-ui/x-ui.sh \
    "$XUI_SCRIPT_SHA256" /usr/bin/x-ui | sha256sum -c - ||
    fail '3X-UI files differ from the v3.10.2 release (VO-1)'
  # Non-interactive installs listen on all addresses; the panel stays local.
  /usr/local/x-ui/x-ui setting -listenIP 127.0.0.1 >/dev/null
  systemctl restart x-ui
  for _ in $(seq 30); do
    ss -H -ltn 'sport = :2053' | grep -q '127.0.0.1:2053' && break
    sleep 1
  done
  ss -H -ltn 'sport = :2053' | tee "$phase_dir/xui-listen.txt"
  grep -q '127.0.0.1:2053' "$phase_dir/xui-listen.txt" || fail '3X-UI panel is not on 127.0.0.1:2053'
  log "3X-UI fixture ready: $(systemctl is-active x-ui)"
}

# S1: an existing host with 3X-UI.
phase_s1() {
  settle
  install_xui_fixture
  existing_host_case s1 new-host.xui
}

# Listeners for the UFW path check run by tests/vm.py around S2.
phase_s2_listen() {
  local port
  settle
  install -d -m 0755 /root/vh-www
  printf 'ok\n' >/root/vh-www/index.html
  for port in 8080 2096; do
    systemd-run --unit "vh-http-$port" python3 -m http.server --bind 0.0.0.0 --directory /root/vh-www "$port"
  done
  for _ in $(seq 30); do
    if ss -H -ltn 'sport = :8080' | grep -q . && ss -H -ltn 'sport = :2096' | grep -q .; then
      log 'listeners on 8080 and 2096'
      return 0
    fi
    sleep 1
  done
  fail 'test listeners did not start'
}

# S2: UFW enabled with custom rules (8080, and 8081 for IPv6 only) besides
# SSH. Before that, while UFW is inactive: an IPv4 rule in a framework file,
# which `ufw status` does not show, and then the IPv6-only added rule, which
# `ufw enable` would put in force (FR-02). VT-51 covers before6.rules.
phase_s2() {
  settle
  command -v ufw >/dev/null || install_packages --no-install-recommends ufw
  sed '/^COMMIT$/i -A ufw-before-input -p tcp --dport 8081 -j ACCEPT' /etc/ufw/before.rules >"$PRIVATE/before.rules"
  existing_host_case s2-framework new-host.ufw-framework "$PRIVATE/before.rules" /etc/ufw/before.rules
  expect_report vt03-s2-framework PASS new-host.ufw
  ufw allow proto tcp to ::/0 port 8081
  existing_host_case s2-inactive new-host.ufw
  expect_text vt03-s2-inactive 'UFW 未启用，但已有 1 条规则'
  expect_report vt03-s2-inactive PASS new-host.ufw-framework
  ufw allow "$GUEST_SSH_PORT/tcp"
  ufw allow 8080/tcp
  ufw --force enable
  existing_host_case s2 new-host.ufw
}

# S3: a custom jail in jail.d.
phase_s3() {
  settle
  install_packages fail2ban
  printf '[recidive]\nenabled = true\n' >/etc/fail2ban/jail.d/custom.conf
  systemctl restart fail2ban || log "fail2ban restart failed: $(systemctl is-active fail2ban || true)"
  existing_host_case s3 new-host.fail2ban
}

# S4: the distribution's docker.io.
phase_s4() {
  settle
  install_packages --no-install-recommends docker.io
  existing_host_case s4 new-host.container
}

main() {
  local phase="${1-}"
  [ "$(id -u)" -eq 0 ] || fail 'run as root'
  phase_dir="$EVIDENCE/$phase"
  install -d -m 0700 "$EVIDENCE" "$PRIVATE"
  rm -rf "$phase_dir"
  install -d -m 0700 "$phase_dir"
  case "$phase" in
    prepare) phase_prepare ;;
    matrix) phase_matrix ;;
    negative) phase_negative ;;
    s1) phase_s1 ;;
    s2-listen) phase_s2_listen ;;
    s2) phase_s2 ;;
    s3) phase_s3 ;;
    s4) phase_s4 ;;
    *) fail "unknown phase: $phase" ;;
  esac
  log "phase $phase passed"
}

# m2.sh sources this file for its helpers.
[ "${BASH_SOURCE[0]}" != "$0" ] || main "$@"

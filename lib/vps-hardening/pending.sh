# shellcheck shell=bash
# The confirmation window (FR-05, design 7.5): arming the automatic restore,
# confirm, and the restores shared by timeout, reboot, failures and rollback.
# A pending change is of one of two kinds, recorded in the marker: apply (undo
# all of it) or ports (undo the port change only, FR-14).

readonly VH_BOOT_UNIT=vps-hardening-rollback.service
readonly VH_BOOT_UNIT_FILE="/etc/systemd/system/$VH_BOOT_UNIT"
readonly VH_TIMER_PREFIX=vps-hardening-timeout
readonly VH_F2B_HOLD_DROPIN=/run/systemd/system/fail2ban.service.d/vps-hardening-install.conf
# The kernel's value for "no audit session" in /proc/<pid>/sessionid and loginuid.
readonly VH_AUDIT_UNSET=4294967295

# What restore_all could not undo, empty when it fully succeeded.
RESTORE_FAILED=''

# Audit login UID and session ID of this process, set by pam_loginuid at login
# and kept across sudo and su.
own_loginuid() {
  cat "/proc/$$/loginuid"
}

own_sessionid() {
  cat "/proc/$$/sessionid"
}

# True when an ancestor of this shell is an sshd process: sshd on OpenSSH 9.6
# and earlier, sshd-session from 9.8 (Debian 13).
session_from_sshd() {
  local pid="$$" name ppid
  while [ "$pid" -gt 1 ]; do
    name="$(awk '$1 == "Name:" { print $2 }' "/proc/$pid/status" 2>/dev/null)" || return 1
    case "$name" in
      sshd | sshd-session) return 0 ;;
    esac
    ppid="$(awk '$1 == "PPid:" { print $2 }' "/proc/$pid/status" 2>/dev/null)" || return 1
    [[ "$ppid" =~ ^[0-9]+$ ]] || return 1
    pid="$ppid"
  done
  return 1
}

boot_unit_content() {
  cat <<EOF
# Managed by vps-hardening. Enabled only while a change awaits confirmation.
[Unit]
Description=vps-hardening: restore the previous configuration after a reboot before confirmation
DefaultDependencies=no
ConditionPathExists=$VH_PENDING_FILE
RequiresMountsFor=$VH_STATE_DIR ${VH_SELF%/*} $VH_LIB_DIR
After=local-fs.target
Before=sysinit.target ssh.service ssh.socket ufw.service fail2ban.service network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
ExecStart=$VH_SELF _restore boot

[Install]
WantedBy=sysinit.target
EOF
}

# Systemd units call the tool by this path while a change is pending.
check_self_path() {
  [[ "$VH_SELF" =~ ^/[A-Za-z0-9._/-]+$ ]] || refuse "本工具的路径含特殊字符，无法写入 systemd 单元：$VH_SELF"
}

# start_timer SECONDS DEADLINE: a transient timer that restores unless
# confirmed, SECONDS from now or at DEADLINE (seconds since the epoch),
# whichever comes first. systemd computes an OnActiveSec= trigger again from
# the time of each daemon-reload (timer_coldplug in src/core/timer.c, v252 to
# v257), so package installs during the wait would move it later; the
# calendar trigger does not move. If the wall clock is set back, the
# monotonic trigger still holds until the next reload; with both, the
# restore can start late by up to the amount the clock was set back.
# Prints the unit name; each arming gets a new name,
# so a restore started by an earlier timer can tell that it has been replaced.
start_timer() {
  local unit
  unit="$VH_TIMER_PREFIX-$(date +%s%N)-$$"
  bounded_change systemd-run --quiet --unit="$unit" --collect \
    --description='vps-hardening: restore the previous configuration unless confirmed' \
    --on-active="$1s" --on-calendar="$(date -u -d "@$2" '+%Y-%m-%d %H:%M:%S UTC')" \
    --timer-property=AccuracySec=1s \
    -- "$VH_SELF" _restore timeout "$unit" >/dev/null
  printf '%s\n' "$unit"
}

stop_timers() {
  bounded_change systemctl stop "$VH_TIMER_PREFIX-*.timer" >/dev/null 2>&1
}

# arm_restore SECONDS KIND: step 6 of apply, and the same for ports: marker,
# boot unit, then timer. Each must work before the first change. Called in a
# condition, so each result is checked explicitly; a timer whose name the
# marker does not hold would skip the restore. VH_APPLY_SESSION is the session
# that makes the change, which confirm must not be.
arm_restore() {
  local timeout_s="$1" unit deadline
  deadline=$(($(date +%s) + timeout_s))
  : >"$VH_PENDING_FILE" || return 1
  state_set kind "$2" "$VH_PENDING_FILE" || return 1
  state_set session "$VH_APPLY_SESSION" "$VH_PENDING_FILE" || return 1
  state_set deadline "$deadline" "$VH_PENDING_FILE" || return 1
  if [ ! -f "$VH_BOOT_UNIT_FILE" ] || [ "$(boot_unit_content)" != "$(cat "$VH_BOOT_UNIT_FILE")" ]; then
    boot_unit_content >"$VH_BOOT_UNIT_FILE.new" || return 1
    chmod 0644 "$VH_BOOT_UNIT_FILE.new" || return 1
    mv -f -- "$VH_BOOT_UNIT_FILE.new" "$VH_BOOT_UNIT_FILE" || return 1
    bounded_change systemctl daemon-reload || return 1
  fi
  bounded_change systemctl enable --quiet "$VH_BOOT_UNIT"
  unit_enabled "$VH_BOOT_UNIT" || return 1
  unit="$(start_timer "$timeout_s" "$deadline")"
  systemctl is-active --quiet "$unit.timer" || return 1
  state_set timer "$unit" "$VH_PENDING_FILE"
  [ "$(state_get timer "$VH_PENDING_FILE")" = "$unit" ]
}

# Step 10 of apply: give the administrator the full confirmation time. The
# new timer starts before the old one stops, so one is always running. Called
# in a condition, like arm_restore.
rearm_timer() {
  local timeout_s="$1" old unit deadline
  old="$(state_get timer "$VH_PENDING_FILE")"
  deadline=$(($(date +%s) + timeout_s))
  unit="$(start_timer "$timeout_s" "$deadline")"
  systemctl is-active --quiet "$unit.timer" || return 1
  state_set timer "$unit" "$VH_PENDING_FILE"
  [ "$(state_get timer "$VH_PENDING_FILE")" = "$unit" ] || return 1
  state_set deadline "$deadline" "$VH_PENDING_FILE" || return 1
  bounded_change systemctl stop "$old.timer" >/dev/null 2>&1 || true
}

# disarm_triggers [boot]: stop the timers and disable the boot unit. At boot
# no timer exists and the manager is not reloaded: only the symlink changes,
# which matters from the next boot on. An apply interrupted before step 6
# never wrote the unit, and disabling a missing unit fails.
disarm_triggers() {
  local nr=()
  if [ "${1-}" = boot ]; then
    nr=(--no-reload)
  else
    stop_timers || true
  fi
  [ ! -e "$VH_BOOT_UNIT_FILE" ] ||
    bounded_change systemctl "${nr[@]}" disable --quiet "$VH_BOOT_UNIT" >/dev/null 2>&1
}

# disarm_restore [boot]: disarm_triggers, then remove the marker. While the
# boot unit could not be disabled the marker stays, so that a reboot still
# restores.
disarm_restore() {
  disarm_triggers "${1-}" || return 1
  rm -f -- "$VH_PENDING_FILE" || return 1
  sync
}

# f2b_hold: while apply installs fail2ban, a drop-in in /run gives
# fail2ban.service a condition that never holds, so the postinst's start is
# skipped. The postinst's enable still runs, unlike under a mask, whose failed
# `systemctl preset` leaves deb-systemd-helper without its record of the unit
# and makes the next upgrade enable the service again after a restore.
f2b_hold() {
  mkdir -p -- "${VH_F2B_HOLD_DROPIN%/*}" &&
    printf '[Unit]\nConditionPathExists=/nonexistent\n' >"$VH_F2B_HOLD_DROPIN" &&
    bounded_change systemctl daemon-reload >>"$VH_LOG_FILE" 2>&1
}

# f2b_release MODE: remove the drop-in of f2b_hold, if the state records one.
# A reboot removes it by itself, so at boot only the record is cleared.
f2b_release() {
  [ "$(state_get f2b_install_hold)" = yes ] || return 0
  if [ "$1" != boot ]; then
    rm -f -- "$VH_F2B_HOLD_DROPIN" || return 1
    rmdir -- "${VH_F2B_HOLD_DROPIN%/*}" 2>/dev/null || true
    bounded_change systemctl daemon-reload >>"$VH_LOG_FILE" 2>&1 || return 1
  fi
  state_set f2b_install_hold no
}

# Put unit enablement and activity back as recorded before package
# installation. A unit that did not exist then ends disabled and stopped.
# At boot the manager is not reloaded, and activity before the reboot does
# not carry over: enabled units start as on any boot, and the start that
# apply's enabling queued for the others is cancelled without waiting.
restore_units() {
  local mode="$1" unit exists enabled active nr=() errors=0
  # An apply interrupted while installing packages may have left the drop-in.
  f2b_release "$mode" || errors=$((errors + 1))
  [ -f "$VH_UNITS_FILE" ] || return "$errors"
  [ "$mode" != boot ] || nr=(--no-reload)
  while read -r unit exists enabled active; do
    if [ "$exists" = no ]; then
      unit_exists "$unit" || continue
      enabled=disabled active=inactive
    fi
    case "$enabled" in
      enabled) bounded_change systemctl "${nr[@]}" enable --quiet "$unit" >/dev/null 2>&1 || errors=$((errors + 1)) ;;
      disabled) bounded_change systemctl "${nr[@]}" disable --quiet "$unit" >/dev/null 2>&1 || errors=$((errors + 1)) ;;
    esac
    if [ "$mode" = boot ]; then
      case "$enabled" in
        enabled | static | alias | indirect | generated) ;;
        *) bounded_change systemctl --no-block stop "$unit" >/dev/null 2>&1 || errors=$((errors + 1)) ;;
      esac
      continue
    fi
    case "$active" in
      active) bounded_change systemctl restart "$unit" >/dev/null 2>&1 || errors=$((errors + 1)) ;;
      inactive | failed) bounded_change systemctl stop "$unit" >/dev/null 2>&1 || errors=$((errors + 1)) ;;
    esac
  done <"$VH_UNITS_FILE"
  [ "$errors" -eq 0 ]
}

# restore_all MODE REASON: undo apply. MODE is runtime or boot; at boot the
# services have not started yet, so nothing is reloaded or disabled at runtime.
# Every step runs even if an earlier one failed; the result says what failed.
restore_all() {
  local mode="$1" reason="$2" failed=() ufw
  RESTORE_FAILED=''
  trap '' INT TERM HUP
  state_set status restoring
  state_set restore_started_at "$(utc_now)"
  # One log line per step, so that the log shows where a slow restore spent its time.
  vh_log "restore ($mode): $reason"
  if [ "$mode" = runtime ]; then
    stop_timers || true
    # New hosts start with UFW inactive (FR-02), so restoring means disabling
    # it. Only a status read as inactive skips that: an unreadable one does
    # not, or the rules apply loaded would stay while the restore succeeds.
    if have ufw && [ "$(state_get ufw_was_active)" != yes ]; then
      ufw="$(ufw_state)" || ufw=unknown
      if [ "$ufw" != inactive ]; then
        bounded_change ufw --force disable >>"$VH_LOG_FILE" 2>&1 || failed+=('UFW 停用')
      fi
    fi
  fi
  # Capture the legacy baseline before its managed jail is restored away.
  [ "$mode" != runtime ] || ssh_restore_capture_baseline || true
  vh_log 'restore: files'
  snapshot_restore "$VH_SNAPSHOT_DIR" >>"$VH_LOG_FILE" 2>&1 || failed+=('文件恢复')
  if [ "$mode" = runtime ]; then
    vh_log 'restore: sshd'
    sshd_cache_clear
    if ssh_startup_probe && bounded /usr/sbin/sshd "${VH_SSHD_ARGS[@]}" -t >>"$VH_LOG_FILE" 2>&1; then
      bounded_change systemctl try-reload-or-restart ssh.service >>"$VH_LOG_FILE" 2>&1 || failed+=('sshd 重新加载')
    else
      failed+=('sshd 配置检查')
    fi
  fi
  vh_log 'restore: units'
  restore_units "$mode" || failed+=('服务状态')
  ssh_restore_endpoint "$mode" discover-after-reload || failed+=('SSH 入口核对')
  if [ "${#failed[@]}" -eq 0 ]; then
    disarm_restore "$mode" || failed+=('撤除自动恢复')
  fi
  if [ "${#failed[@]}" -eq 0 ]; then
    # A port change pending at the time is undone with everything else.
    rm -rf -- "$VH_PORTS_SNAPSHOT_DIR"
    # The status goes last: preflight and rollback act on it.
    if state_set rolled_back_at "$(utc_now)" && state_set rollback_reason "$reason" &&
      state_set status rolled-back; then
      vh_log "restore ($mode) done"
      return 0
    fi
    failed+=('状态记录')
  fi
  restore_failed "$mode" "$reason" "${failed[@]}"
}

# restore_failed MODE REASON FAILED...: keep the marker and boot unit so that
# a reboot tries again. Only when the final records failed are they already
# gone; the status then still allows rollback.
restore_failed() {
  local mode="$1" reason="$2"
  shift 2
  state_set status restore-failed
  state_set rollback_reason "$reason; 失败：$(join_by '、' "$@")"
  vh_log "restore ($mode) failed: $*"
  RESTORE_FAILED="$(join_by '、' "$@")"
  return 1
}

# restore_ports MODE REASON: undo a pending port change (FR-14): the UFW rule
# files, the declared ports and the rule record as before it; the state is
# applied again. At boot UFW has not started yet and loads the restored files.
restore_ports() {
  local mode="$1" reason="$2" failed=()
  RESTORE_FAILED=''
  trap '' INT TERM HUP
  state_set status restoring
  state_set restore_started_at "$(utc_now)"
  vh_log "port restore ($mode): $reason"
  [ "$mode" != runtime ] || stop_timers || true
  [ "$mode" != runtime ] || ssh_restore_capture_baseline || true
  snapshot_restore "$VH_PORTS_SNAPSHOT_DIR" >>"$VH_LOG_FILE" 2>&1 || failed+=('文件恢复')
  if [ "$mode" = runtime ]; then
    bounded_change ufw reload >>"$VH_LOG_FILE" 2>&1 || failed+=('UFW 重新加载')
  fi
  if ! [ -f "$VH_PORTS_SNAPSHOT_DIR/open" ] ||
    ! state_set open "$(cat "$VH_PORTS_SNAPSHOT_DIR/open")" ||
    ! record_digest /etc/ufw/user.rules || ! record_digest /etc/ufw/user6.rules; then
    failed+=('记录恢复')
  fi
  ssh_restore_endpoint "$mode" || failed+=('SSH 入口核对')
  if [ "${#failed[@]}" -eq 0 ]; then
    disarm_restore "$mode" || failed+=('撤除自动恢复')
  fi
  if [ "${#failed[@]}" -eq 0 ]; then
    rm -rf -- "$VH_PORTS_SNAPSHOT_DIR"
    if state_set ports_rolled_back_at "$(utc_now)" && state_set ports_rollback_reason "$reason" &&
      state_set status applied; then
      vh_log "port restore ($mode) done"
      return 0
    fi
    failed+=('状态记录')
  fi
  restore_failed "$mode" "端口变更：$reason" "${failed[@]}"
}

# restore_report [ports]
restore_report() {
  if [ -n "${RESTORE_FAILED-}" ]; then
    printf '[x] 恢复未全部完成（%s），详见 %s。请从服务商控制台检查 SSH 和 UFW。\n' "$RESTORE_FAILED" "$VH_LOG_FILE" >&2
  elif [ "${1-}" = ports ]; then
    printf '已恢复到端口变更前的规则：公开端口 %s\n' "$(open_ports_text "$(state_get open)")"
  else
    printf '已恢复到应用前的配置。本工具安装的软件包保留：%s\n' "$(state_get packages_added | sed 's/^$/（无）/')"
  fi
}

# specs_text SPEC...: port specifications for people, "/both" left out.
specs_text() {
  local spec items=()
  for spec in "$@"; do
    items+=("${spec%/both}")
  done
  join_by '、' "${items[@]}"
}

# open_ports_text uses a verified SSH port only; unknown is not guessed as 22.
open_ports_text() {
  # shellcheck disable=SC2086 # split into specifications on purpose
  if [ -n "${VH_SSH_PORT-}" ]; then
    specs_text "$VH_SSH_PORT/tcp" $1
  else
    specs_text $1
    printf '（SSH 管理端口尚未核实）'
  fi
}

# vps-hardening _restore timeout UNIT | _restore boot (run by systemd only).
cmd_restore() {
  local mode="${1-}" unit="${2-}" kind
  [ "$(id -u)" -eq 0 ] || usage_error '需要 root 权限'
  case "$mode" in
    timeout) [ -n "$unit" ] || usage_error '缺少定时器名称' ;;
    boot) ;;
    *) usage_error "未知的恢复方式：$mode" ;;
  esac
  vh_tmp_init
  # Apply or confirm may hold the lock; their outcome decides what is left to do.
  # Giving up is written to the tool's log as well: systemd keeps this output
  # only in the journal of a unit that is gone by then (--collect).
  if ! vh_lock 900; then
    vh_log "restore ($mode${unit:+ $unit}) gave up after waiting 900 s for the operation lock; this trigger restores nothing" 2>/dev/null || true
    internal_error '等待操作锁超时：另一个 vps-hardening 操作一直持有操作锁，这次触发的自动恢复已放弃'
  fi
  if [ ! -e "$VH_PENDING_FILE" ]; then
    printf '没有待确认的变更，无需恢复。\n'
    exit "$VH_EXIT_OK"
  fi
  if [ "$mode" = timeout ] && [ "$(state_get timer "$VH_PENDING_FILE")" != "$unit" ]; then
    printf '定时器 %s 已被替换，由新的定时器处理。\n' "$unit"
    exit "$VH_EXIT_OK"
  fi
  kind="$(state_get kind "$VH_PENDING_FILE")"
  if [ "$kind" = ports ]; then
    if [ "$mode" = timeout ]; then
      restore_ports runtime '确认超时' || true
    else
      restore_ports boot '待确认期间重启' || true
    fi
  elif [ "$mode" = timeout ]; then
    restore_all runtime '确认超时' || true
  else
    restore_all boot '待确认期间重启' || true
  fi
  # The boot restore enables and disables units with --no-reload. From systemd
  # 255 on, such a change makes every unit report NeedDaemonReload=yes until
  # the next reload (unit_file_state_outdated in src/core/manager.h), and the
  # SSH probe cannot tell that from an edited ssh.service. One reload at the
  # end; the restore itself does not depend on it.
  if [ "$mode" = boot ] && ! bounded_change systemctl daemon-reload >>"$VH_LOG_FILE" 2>&1; then
    vh_log 'daemon-reload after the boot restore failed'
  fi
  restore_report "$kind"
  [ -z "${RESTORE_FAILED-}" ] || exit "$VH_EXIT_FAIL"
}

cmd_confirm() {
  local status loginuid sessionid kind command=apply record=confirmed_at
  [ "$#" -eq 0 ] || usage_error "confirm 不接受参数：$1"
  [ "$(id -u)" -eq 0 ] || refuse '需要 root 权限：请用 root 的密钥登录后执行'
  vh_tmp_init  # explicitly cleaned before exec, which skips EXIT traps
  vh_lock 0 || refuse '另一个 vps-hardening 操作正在进行，请稍后再试'
  status="$(state_get status)"
  case "$status" in
    pending | ports-pending) ;;
    *) status='' ;;
  esac
  if [ -z "$status" ] || [ ! -e "$VH_PENDING_FILE" ]; then
    refuse "当前没有待确认的变更（状态：$(state_get status | sed 's/^$/未应用/')）"
  fi
  kind="$(state_get kind "$VH_PENDING_FILE")"
  [ "$kind" != ports ] || command=ports
  loginuid="$(own_loginuid)"
  sessionid="$(own_sessionid)"
  if [ "$loginuid" != 0 ]; then
    refuse '确认必须在以 root 登录的会话中执行；经 sudo 或 su 切换到 root 不算。请用 root 的密钥开一个新的 SSH 会话'
  fi
  if [ "$sessionid" = "$VH_AUDIT_UNSET" ] || ! [[ "$sessionid" =~ ^[0-9]+$ ]]; then
    refuse '当前会话没有登录会话编号，无法确认它是新的 SSH 会话'
  fi
  if [ "$sessionid" = "$(state_get session "$VH_PENDING_FILE")" ]; then
    refuse "这是执行 $command 的会话。请保持它，另开一个终端，用 root 的密钥登录后再执行 confirm"
  fi
  session_from_sshd || refuse '当前会话不是经 SSH 登录的；确认要证明 root 的密钥登录可用'
  ssh_endpoint_report confirm.endpoint || refuse "确认前 SSH 入口不符合记录：$VH_SSH_ERROR"
  if ! ssh_confirm_connection; then
    report FAIL confirm.connection "${VH_SSH_ERROR:-无法核实当前会话的本机连接端口}"
    refuse '未撤除恢复机制，请核对 SSH 管理入口'
  fi
  report PASS confirm.connection "新会话连接本机 SSH $VH_SSH_PORT/tcp"

  # The marker goes last: until then the status stays pending and confirm
  # can be run again (design 2.6).
  disarm_triggers ||
    internal_error '撤除自动恢复失败：状态仍为待确认，自动恢复可能已部分撤除，例如定时器已经停止。请重新执行 confirm'
  [ "$kind" != ports ] || record=ports_confirmed_at
  if ! state_set "$record" "$(utc_now)" || ! state_set status applied; then
    internal_error '无法记录确认：状态仍为待确认，自动恢复可能已部分撤除。请重新执行 confirm'
  fi
  rm -f -- "$VH_PENDING_FILE"
  sync
  if [ "$kind" = ports ]; then
    rm -rf -- "$VH_PORTS_SNAPSHOT_DIR"
    vh_log "port change confirmed from session $sessionid"
    printf '已确认，端口变更生效：公开端口 %s。自动恢复已撤除。\n\n' "$(open_ports_text "$(state_get open)")"
  else
    vh_log "confirmed from session $sessionid"
    printf '已确认，加固生效。自动恢复已撤除。\n\n'
  fi
  print_tunnel_hint
  printf '\n== 验证\n'
  rm -rf -- "$VH_TMP"
  VH_TMP=''
  trap - EXIT
  exec 9>&-
  exec "$VH_SELF" verify
}

print_tunnel_hint() {
  printf '本机 SSH 端口：%s；公网端口须由管理员核实，不能由本机端口推断。\n' "${VH_SSH_PORT:-未核实}"
  printf '访问面板（安装 3X-UI 之后）：将占位符替换为已核实的公网入口，在本机执行\n'
  printf '  ssh -p <公网SSH端口> -N -L 127.0.0.1:8443:127.0.0.1:%s -i <私钥> -o IdentitiesOnly=yes -o ExitOnForwardFailure=yes root@<VPS 地址>\n' \
    "$(state_get panel_port)"
  printf '然后在本机浏览器打开 http://127.0.0.1:8443/ 加面板的访问路径（面板配置了证书时用 https）。\n'
}

# Capture only in memory. A failed capture never blocks snapshot restoration.
ssh_restore_capture_baseline() {
  VH_RESTORE_SSH_LEGACY=no
  VH_RESTORE_SSH_PORT=''
  VH_RESTORE_SSH_ACTIVATION=''
  VH_RESTORE_SSH_LISTENERS=''
  if ssh_endpoint_check_record; then
    VH_RESTORE_SSH_LEGACY="${VH_SSH_LEGACY:-no}"
    VH_RESTORE_SSH_PORT="$VH_SSH_PORT"
    VH_RESTORE_SSH_ACTIVATION="$VH_SSH_ACTIVATION"
    VH_RESTORE_SSH_LISTENERS="$VH_SSH_LISTENERS"
    return 0
  fi
  return 1
}

ssh_restore_endpoint() {
  local mode="$1"
  if [ "$mode" = boot ]; then
    report SKIP restore.endpoint 'SSH 启动前：入口未验证；启动后须 verify 及外部新会话验收'
    vh_log 'restore.endpoint SKIP: SSH not started; runtime endpoint unverified'
    return 0
  fi
  # A new record is always checked against disk. A proven legacy baseline is
  # retained in memory because restoring the old jail can remove its evidence.
  if [ "${VH_RESTORE_SSH_LEGACY-}" = yes ] && [ -n "${VH_RESTORE_SSH_PORT-}" ]; then
    if ssh_endpoint_discover "${2:-discover}" && [ "$VH_SSH_PORT" = "$VH_RESTORE_SSH_PORT" ] &&
      [ "$VH_SSH_ACTIVATION" = "$VH_RESTORE_SSH_ACTIVATION" ] &&
      [ "$VH_SSH_LISTENERS" = "$VH_RESTORE_SSH_LISTENERS" ]; then
      report PASS restore.endpoint '恢复后的本机 SSH 入口符合已核实的旧基线；公网登录未验证'
      return 0
    fi
    VH_SSH_ERROR="${VH_SSH_ERROR:-恢复后的入口与旧基线不一致}"
  elif ssh_endpoint_check_record "${2:-discover}"; then
    report PASS restore.endpoint '恢复后的本机 SSH 入口符合记录；公网登录未验证'
    return 0
  fi
  report FAIL restore.endpoint "${VH_SSH_ERROR:-无法核实恢复后的 SSH 入口}"
  vh_log "restore.endpoint FAIL: ${VH_SSH_ERROR:-unverifiable}"
  return 1
}

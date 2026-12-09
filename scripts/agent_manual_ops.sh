#!/usr/bin/env bash

set -euo pipefail

SVC="wazuh-agent"

need_sudo() {
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    echo "sudo"
  else
    echo ""
  fi
}

cmd_status() {
  echo "service state: $(systemctl is-active "$SVC" 2>/dev/null || true)"
  echo "--- journal (last 5) ---"
  journalctl -u "$SVC" -n 5 --no-pager 2>/dev/null || true
}

cmd_stop() {
  $(need_sudo) systemctl stop "$SVC"
  echo "stopped $SVC"
}

cmd_start() {
  $(need_sudo) systemctl start "$SVC"
  echo "started $SVC"
}

cmd_restart() {
  $(need_sudo) systemctl restart "$SVC"
  echo "restarted $SVC"
}

cmd_toggle() {
  echo "[1/3] stopping $SVC ..."
  cmd_stop
  echo
  echo "  Poll the Manager API from the test machine until the agent status becomes disconnected:"
  echo "    GET https://<manager>:55000/agents?agents_list=<agent_id>"
  echo "  (Wazuh keepalive defaults to 30s; usually becomes disconnected within 30-60s)"
  echo
  read -r -p "Once you observe disconnected, press Enter to restart the service..." _
  echo "[3/3] starting $SVC ..."
  cmd_start
  echo "  After starting, poll until status returns to active."
}

cmd_inject_log() {
  local marker="${1:-manual-$(date +%s)}"
  local log_msg="Failed password for invalid user ${marker} from 192.0.2.1 port 54321 ssh2"
  logger -p auth.warning -t sshd "$log_msg"
  echo "test log written (facility=auth.warning, tag=sshd)"
  echo
  echo "  marker : ${marker}"
  echo "  Query on the Manager side (requires /alerts):"
  echo "    GET /alerts?limit=200&sort=-timestamp"
  echo "  Filter: agent.name == <agent_name> and (full_log or rule.description) contains marker"
}

usage() {
  cat <<'EOF'
Usage:
  status                Show wazuh-agent service status
  stop                  Stop the service
  start                 Start the service
  restart               Restart the service
  toggle                Stop -> observe -> start (manual online/offline switch)
  inject-log [marker]   Produce a test log that triggers a rule
EOF
  exit 1
}

case "${1:-}" in
  status)     cmd_status ;;
  stop)       cmd_stop ;;
  start)      cmd_start ;;
  restart)    cmd_restart ;;
  toggle)     cmd_toggle ;;
  inject-log) shift; cmd_inject_log "$@" ;;
  *)          usage ;;
esac

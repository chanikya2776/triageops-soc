#!/usr/bin/env bash
# Normal admin activity that can trigger the same Wazuh rules as the attacks.
# Run as an admin user with sudo on the lab host:  ./benign_activity.sh 3
set -euo pipefail
ROUNDS="${1:-3}"
LOG="${LOG:-./run_log.csv}"
[ -f "$LOG" ] || echo "kind,technique,start_utc,end_utc" > "$LOG"

stamp() { date -u +%Y-%m-%dT%H:%M:%S+00:00; }
record() { echo "benign,$1,$2,$(stamp)" >> "$LOG"; }

for _ in $(seq "$ROUNDS"); do
  s=$(stamp); sudo apt-get update -qq >/dev/null; record package-update "$s"; sleep 30
  s=$(stamp); sudo useradd -m -c "backup service" svc-backup && sudo userdel -r svc-backup; record admin-user-change "$s"; sleep 30
  s=$(stamp); (crontab -l 2>/dev/null; echo "0 2 * * * /usr/bin/true # nightly check") | crontab - && crontab -r; record admin-cron-edit "$s"; sleep 30
  s=$(stamp); sudo systemctl restart cron; record service-restart "$s"; sleep 30
  s=$(stamp); ssh -o BatchMode=yes -o StrictHostKeyChecking=no localhost true 2>/dev/null || true; record ssh-login "$s"; sleep 30
done
echo "Benign activity logged to $LOG"

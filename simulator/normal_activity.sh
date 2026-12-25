#!/usr/bin/env bash
# Benign activity simulator for victim-1 baseline data

LOG="$HOME/sim/sim.log"
WORK="$HOME/work"
log() { echo "$(date -Is) $1" >> "$LOG"; }

# Random start so events don't cluster on exact 5-min boundaries
[[ -z "$NODELAY" ]] && sleep $((RANDOM % 200))

# VM clock is UTC: 03-12 UTC = 08:30-18:30 IST working hours
HOUR=$((10#$(date -u +%H)))
if (( HOUR >= 3 && HOUR <= 12 )); then
  ACTIONS=$((RANDOM % 4 + 1))
else
  ACTIONS=$((RANDOM % 2))
fi

file_work() {
  local f="$WORK/notes_$((RANDOM % 10)).txt"
  case $((RANDOM % 3)) in
    0) echo "$(date) note $RANDOM" >> "$f"; log "file_append $f" ;;
    1) [[ -f "$f" ]] && cp "$f" "$f.bak" && log "file_copy $f" ;;
    2) rm -f "$f.bak"; log "file_cleanup $f.bak" ;;
  esac
}
ssh_login()     { ssh -o BatchMode=yes localhost "uptime >/dev/null"; log "ssh_login"; }
sudo_status()   { sudo /usr/bin/systemctl status ssh --no-pager >/dev/null; log "sudo_status"; }
sudo_journal()  { sudo /usr/bin/journalctl -n 20 --no-pager >/dev/null; log "sudo_journal"; }
typo_login() {
  sshpass -p "wrong$RANDOM" ssh -o PubkeyAuthentication=no -o StrictHostKeyChecking=no "$USER@localhost" true 2>/dev/null
  sleep $((RANDOM % 5 + 2))
  ssh_login
  log "typo_then_login"
}
config_change() { echo "setting=$RANDOM" | sudo /usr/bin/tee /etc/simapp/app.conf >/dev/null; log "config_change"; }
apt_update()    { sudo /usr/bin/apt-get update -qq >/dev/null 2>&1; log "apt_update"; }

for ((i = 0; i < ACTIONS; i++)); do
  r=$((RANDOM % 100))
  if   (( r < 35 )); then file_work
  elif (( r < 55 )); then ssh_login
  elif (( r < 70 )); then sudo_status
  elif (( r < 82 )); then sudo_journal
  elif (( r < 90 )); then typo_login
  elif (( r < 96 )); then config_change
  else                    apt_update
  fi
  sleep $((RANDOM % 25 + 5))
done

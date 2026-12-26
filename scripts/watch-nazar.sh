#!/usr/bin/env bash
# Run this on ANOTHER computer, every minute (cron). Nazar cannot report its own death.
#   */1 * * * * bash watch-nazar.sh https://nazar.example.uz [ca.crt] 'mail -s "$1" duty@example.uz'
# The command gets one line as $1, only when the state changes.
set -Eeuo pipefail
url=${1:?Address of Nazar}; ca=${2:-}; tell=${3:-}
state=${XDG_STATE_HOME:-$HOME/.local/state}/nazar-watch-$(printf %s "$url" | cksum | cut -d' ' -f1)
mkdir -p "$(dirname "$state")"
before=$(cat "$state" 2> /dev/null || echo 'up 0')
if curl -fsS --max-time 10 ${ca:+--cacert "$ca"} -o /dev/null "$url/uz/sign-in" 2> /dev/null && curl -fsS --max-time 10 ${ca:+--cacert "$ca"} -o /dev/null "$url/health" 2> /dev/null; then
  now='up 0'
else
  now="down $(( $([[ $before == down* ]] && echo "${before#down }" || echo 0) + 1 ))"
fi
echo "$now" > "$state"
message=
# Three misses in a row, so one lost packet wakes nobody.
[[ $now == 'down 3' ]] && message="NAZAR does not answer: $url"
[[ $now == 'up 0' && $before == down* && ${before#down } -ge 3 ]] && message="NAZAR answers again: $url"
[[ -z $message ]] && exit 0
echo "$message"
[[ -z $tell ]] || bash -c "$tell" nazar-watch "$message"

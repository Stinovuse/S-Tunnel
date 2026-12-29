#!/usr/bin/env bash
# Сборка на GitHub для последнего коммита: по строке на каждый шаг, в конце итог. Запускать в фоне.
#   bash build/ci.sh        следить до конца
#   bash build/ci.sh now    одной строкой: что идёт сейчас
R=repos/Stinovuse/S-Tunnel; sha=$(git rev-parse HEAD); last=''; t0=$(date +%s); id=''
since() { local s=$(( $(date +%s) - t0 )); printf '%d:%02d' $((s / 60)) $((s % 60)); }
while :; do
  [ -n "$id" ] || id=$(gh api "$R/actions/runs?head_sha=$sha&per_page=1" --jq '.workflow_runs[0].id // empty' 2>/dev/null)
  if [ -z "$id" ]; then
    [ "$1" = now ] && { echo 'сборка ещё не началась'; exit; }
    [ $(( $(date +%s) - t0 )) -gt 120 ] && { echo 'сборка не началась за 2 минуты'; exit 1; }
    sleep 5; continue
  fi
  j=$(gh api "$R/actions/runs/$id/jobs" --jq '.jobs[0] | [(.conclusion // "-"), ([.steps[] | select(.status == "completed")] | length), (.steps | length), ([.steps[] | select(.status == "in_progress") | .name][0] // "-"), ([.steps[] | select(.conclusion == "failure") | .name][0] // "-")] | @tsv' 2>/dev/null)
  if [ -n "$j" ]; then
    IFS=$'\t' read -r done n all step bad <<< "$j"
    if [ "$done" != - ]; then
      if [ "$done" = success ]; then echo "[$(since)] готово, все шаги прошли"; exit 0; fi
      echo "[$(since)] ошибка ($done) на шаге: $bad"; echo "журнал: gh api $R/actions/runs/$id/jobs"; exit 1
    fi
    [ "$step" != - ] && [ "$step" != "$last" ] && { echo "[$(since)] шаг $((n + 1)) из $all: $step"; last=$step; }
    [ "$1" = now ] && { [ -n "$last" ] || echo 'сборка в очереди'; exit; }
  fi
  sleep 5
done

#!/bin/bash
set -euo pipefail
PATH=/usr/local/go/bin:/usr/bin:/bin
LC_ALL=C

check_func_report() {
    local report=$1
    awk '
    BEGIN {
      order[1]="config"; order[2]="devicestore"; order[3]="devices"; order[4]="router"
      order[5]="domain"; order[6]="protocol"; order[7]="signalingws"; order[8]="session"
      threshold["protocol"]=90; threshold["domain"]=90; threshold["session"]=85; threshold["router"]=85
      threshold["devices"]=85; threshold["signalingws"]=80; threshold["config"]=80
      threshold["devicestore"]=80
    }
    /^total:/ {
      if ($NF !~ /^[0-9]+([.][0-9]+)?%$/) bad=1
      saw_total=1
      next
    }
    {
      if (NF < 3 || $NF !~ /^[0-9]+([.][0-9]+)?%$/) { bad=1; next }
      file=$1; sub(/:[0-9]+:$/, "", file); group=""
      if (file ~ /\/pkg\/homelinkv1\//) group="protocol"
      else if (file ~ /\/internal\/domain\//) group="domain"
      else if (file ~ /\/internal\/application\/session\//) group="session"
      else if (file ~ /\/internal\/application\/router\//) group="router"
      else if (file ~ /\/internal\/application\/devices\//) group="devices"
      else if (file ~ /\/internal\/adapter\/signalingws\//) group="signalingws"
      else if (file ~ /\/internal\/platform\/config\//) group="config"
      else if (file ~ /\/internal\/adapter\/devicestore\//) group="devicestore"
      if (group != "") {
        value=$NF; sub(/%$/, "", value)
        if (seen[group]++) bad=1
        percent[group]=value+0
      }
    }
    END {
      failed=bad || !saw_total
      for (ordinal=1; ordinal<=8; ordinal++) {
        group=order[ordinal]
        if (!seen[group] || percent[group] < threshold[group]) failed=1
      }
      exit failed
    }' "$report"
}

if test "${1:-}" = --func-report; then
    test "$#" -eq 2
    test -f "$2"
    check_func_report "$2"
    exit
fi

test "$#" -le 1
profile=${1:-coverage.out}
test -f "$profile"
head -n 1 "$profile" | grep -Eq '^mode: (atomic|count|set)$'
if grep -Eq '/(mock_[^/]*|[^/]*_mock)\.go:' "$profile"; then
    echo 'coverage: generated mock included in profile' >&2
    exit 1
fi

func_report=$(mktemp)
cleanup() {
    rm -f -- "$func_report"
}
trap cleanup EXIT INT TERM
go tool cover -func="$profile" >"$func_report"

# Validate the complete go tool report separately. Exact statement aggregation
# below uses the profile counters because the func report intentionally omits
# per-function statement counts.
awk '
  /^total:/ { saw_total=1; if ($NF !~ /^([0-9]+([.][0-9]+)?|[0-9]+[.][0-9]+)%$/) bad=1; next }
  { if (NF < 3 || $NF !~ /^[0-9]+([.][0-9]+)?%$/) bad=1; saw_row=1 }
  END { exit bad || !saw_row || !saw_total }
' "$func_report"

awk '
BEGIN {
  order[1]="config"; order[2]="devicestore"; order[3]="devices"; order[4]="router"
  order[5]="domain"; order[6]="protocol"; order[7]="signalingws"; order[8]="session"
  threshold["protocol"]=90; threshold["domain"]=90; threshold["session"]=85; threshold["router"]=85
  threshold["devices"]=85; threshold["signalingws"]=80; threshold["config"]=80
  threshold["devicestore"]=80
}
NR == 1 { next }
{
  if (NF != 3 || $1 !~ /:[0-9]+[.][0-9]+,[0-9]+[.][0-9]+$/ || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/) {
    bad=1
    next
  }
  location=$1
  sub(/:[0-9]+[.][0-9]+,[0-9]+[.][0-9]+$/, "", location)
  statements=$2+0
  count=$3+0
  group=""
  if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/pkg\/homelinkv1\//) group="protocol"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/domain\//) group="domain"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/application\/session\//) group="session"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/application\/router\//) group="router"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/application\/devices\//) group="devices"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/adapter\/signalingws\//) group="signalingws"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/platform\/config\//) group="config"
  else if (location ~ /^github[.]com\/balyakin\/homelink-gateway\/internal\/adapter\/devicestore\//) group="devicestore"
  if (group != "") {
    total[group]+=statements
    if (count > 0) covered[group]+=statements
  }
}
END {
  failed=bad
  for (ordinal=1; ordinal<=8; ordinal++) {
    group=order[ordinal]
    if (total[group] == 0) {
      printf "coverage: missing package group %s\n", group > "/dev/stderr"
      failed=1
      continue
    }
    percent=covered[group]*100/total[group]
    printf "%-12s %.2f%% (minimum %.1f%%)\n", group, percent, threshold[group]
    if (covered[group]*100 < threshold[group]*total[group]) failed=1
  }
  exit failed
}' "$profile"

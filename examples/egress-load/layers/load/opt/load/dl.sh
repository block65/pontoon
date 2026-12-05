#!/bin/sh
# Parallel downloads, each hashed as it arrives and never stored.
# usage: dl.sh TAG FLOWS RATE URL MAX_TIME
#   RATE      bytes a second each flow reads at (curl --limit-rate); 0 for no limit
#   MAX_TIME  seconds before curl gives up on one download
# One line per flow: flow=I exit=CURL_EXIT size=BYTES seconds=S sha256=HEX
TAG=$1 FLOWS=$2 RATE=$3 URL=$4 MAXT=$5
D=/tmp/$TAG
rm -rf "$D"
mkdir -p "$D"
i=0
while [ "$i" -lt "$FLOWS" ]; do
  (
    set -- --max-time "$MAXT"
    [ "$RATE" != 0 ] && set -- "$@" --limit-rate "$RATE"
    sum=$(curl -sS "$@" -w '%{stderr}W exit=%{exitcode} size=%{size_download} seconds=%{time_total}\n' "$URL" 2>"$D/e$i" | sha256sum | cut -d' ' -f1)
    echo "flow=$i $(sed -n 's/^W //p' "$D/e$i") sha256=$sum" > "$D/r$i"
  ) &
  i=$((i + 1))
done
wait
cat "$D"/r*
grep -hv '^W ' "$D"/e* | sort | uniq -c | sed 's/^/error: /' | head -5
exit 0

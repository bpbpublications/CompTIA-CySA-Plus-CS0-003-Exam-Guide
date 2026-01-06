LOG_DIR="/var/log/fw"
THRESHOLD=25
API_KEY="YOUR_API_KEY_HERE"
LOOKBACK=$(date -u -d "7 days ago" +"%s")
echo "[*] Hunting high-frequency offenders in $LOG_DIR …"
for file in "$LOG_DIR"/deny_logs*.csv; do
  awk -F, -v lb="$LOOKBACK" '
   BEGIN{IGNORECASE=1}
   function iso2epoch(ts, cmd) {
   cmd="date -u -d \"" ts "\" +%s"; cmd | getline e; close(cmd); return e
}
   iso2epoch($1) >= lb && toupper($3)=="DENY" {print $2}
   ' "$file"
done | sort | uniq -c | awk -v t="$THRESHOLD" '$1>=t{print $2}' >    suspects.txt
echo "[+] $(wc -l < suspects.txt) suspect IP(s) stored in suspects.txt"
[ -s suspects.txt ] || { echo "[x] No offenders above threshold"; exit 0; }
while read -r ip; do
  echo -n "[*] Checking $ip … "
  resp=$(curl -sG https://api.abuseipdb.com/api/v2/check \
    --data-urlencode "ipAddress=$ip" \
    --data-urlencode "maxAgeInDays=90" \
    -H "Key: $API_KEY" -H "Accept: application/json")
  score=$(echo "$resp" | jq -r '.data.abuseConfidenceScore // "NA"')
  country=$(echo "$resp" | jq -r '.data.countryCode // "??"')
  printf "score=%s country=%s\n" "$score" "$country"
done < suspects.txt
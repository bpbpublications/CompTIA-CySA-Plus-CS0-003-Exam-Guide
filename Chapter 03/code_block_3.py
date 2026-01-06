import csv
import collections
import requests
from datetime import datetime, timedelta
LOG_PATH = "/var/log/fw/deny_logs.csv"
THRESHOLD = 25
cutoff = datetime.utcnow() - timedelta(days=7)
hits = collections.Counter()
with open(LOG_PATH, newline="") as fh:
    reader = csv.DictReader(fh)
    for row in reader:
        ts = datetime.fromisoformat(row["timestamp"])
        if ts >= cutoff and row["action"] == "DENY":
            hits[row["src_ip"]] += 1
suspects = [ip for ip, count in hits.items() if count >= THRESHOLD]
print(f"[+] {len(suspects)} high-frequency offenders found in 7-day window")
API_KEY = "YOUR_API_KEY_HERE"
headers = {"X-Key": API_KEY, "Accept": "application/json"}
def lookup(ip):
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    try:
        r = requests.get(url, headers=headers, timeout=6)
        r.raise_for_status()
        data = r.json()["data"]
        return data["abuseConfidenceScore"], data["countryCode"]
    except Exception as e:
        print(f"[-] lookup failed for {ip}: {e}")
        return None, None
for ip in suspects:
    score, cc = lookup(ip)
    tag = "⚠️  malicious" if score and score >= 50 else "ℹ️  unknown/low"
    print(f"{ip:15}  score={score:3}  country={cc}  {tag}")
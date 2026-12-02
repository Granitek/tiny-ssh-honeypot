import json
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

# Konfiguracja
THRESHOLD = 10
WINDOW_SECONDS = 60

# Wczytanie logów
with open("honeypot.jsonl", encoding="utf-8") as f:
    events = [json.loads(line) for line in f if line.strip()]

logins = [e for e in events if e["event"] == "login_attempt"]
connections = [e for e in events if e["event"] == "connection"]

print(f"Połączeń: {len(connections)}")
print(f"Prób logowania: {len(logins)}")

print("Top IP:", Counter(
    e["src_ip"] for e in logins
).most_common(5))

print("Top loginy:", Counter(
    e["username"] for e in logins
).most_common(5))

print("Top hasła:", Counter(
    e["password"] for e in logins
).most_common(5))


# DETEKCJA BRUTE FORCE
attempts_by_ip = defaultdict(list)

for event in logins:
    ts = datetime.fromisoformat(
        event["ts"].replace("Z", "+00:00")
    )
    attempts_by_ip[event["src_ip"]].append(ts)

alerts = []

for ip, tss in attempts_by_ip.items():
    tss.sort()
    window = deque()

    for ts in tss:
        # Usuń próby starsze niż 60 sekund
        while window and (
            ts - window[0]
        ).total_seconds() > WINDOW_SECONDS:
            window.popleft()

        window.append(ts)

        if len(window) > THRESHOLD:
            alert = {
                "src_ip": ip,
                "attempts": len(window),
                "window_seconds": WINDOW_SECONDS,
                "first_seen": window[0].isoformat(),
                "last_seen": ts.isoformat(),
                "mitre_attack": "T1110 - Brute Force"
            }

            alerts.append(alert)
            print(
                f"[ALERT] BRUTE FORCE: {ip} "
                f"- {len(window)} prób w 60 sekund"
            )

            # Nie generuj kolejnego alertu dla tego samego
            # IP w tym samym oknie analizy
            break

print(f"\nWykryte alerty: {len(alerts)}")


# Zapis alertów
with open("alerts.json", "w", encoding="utf-8") as f:
    json.dump(alerts, f, indent=4, ensure_ascii=False)

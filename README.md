# PhishLens

Paste a suspicious message or link, get a risk score where **every point is
explained** — urgency pressure, credential requests, brand impersonation in
the domain, URL shorteners, IP hosts, punycode, high-abuse TLDs. Fully
offline: no API key, no network, nothing you paste leaves the device.
Built for GenHacks (AI, Agentic Systems, Cybersecurity & Dev Tools track)
by OYOLO.

## Run
```sh
python3 phishlens.py "URGENT: verify your password at http://paypal-secure-login.xyz"
python3 phishlens.py --json "your message here"
echo "message" | python3 phishlens.py
```

## Why explainable?
Black-box "this is spam" verdicts teach nothing. PhishLens names each signal
so students learn to spot the next phish themselves — security education
that works on the message in front of you.

## Status / next
- [x] Scoring engine + CLI + JSON output, 4 unit tests passing
- [x] Single-file HTML demo (`index.html`)
- [ ] Demo video (≤3 min) + Devpost submission before 2026-12-26 17:00 ET

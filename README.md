# PhishLens

Paste a suspicious message or link, get a risk score where **every point is
explained**. Fully offline: no API key, no network, nothing you paste leaves
the device. Built for GenHacks (AI, Agentic Systems, Cybersecurity & Dev
Tools track) by OYOLO.

## Why explainable?

Black-box "this is spam" verdicts teach nothing. PhishLens names each signal
so students learn to spot the next phish themselves — security education
that works on the message in front of you.

## Features

Rule-based scoring (0–100, capped) with a named signal and detail for every
point, covering:

- **Message pressure**: urgency pressure, credential requests, money lures,
  generic greetings (English and Chinese keyword sets).
- **URL tricks**: brand impersonation in the domain, URL shorteners,
  IP-address hosts, punycode and homograph hosts, high-abuse TLDs,
  hyphen-stuffed domains, deep subdomain chains, `@`-authority tricks,
  and link-text vs. destination mismatch.
- **Attachment lures**: executable or pressured attachments / macro prompts.
- **JSON output** (`--json`) for embedding, and a single-file browser demo
  (`index.html`) that runs with no server.

## Quick start

Requires Python 3.10+ (standard library only).

```bash
python3 phishlens.py "URGENT: verify your password at http://paypal-secure-login.xyz"
python3 phishlens.py --json "your message here"
echo "message" | python3 phishlens.py
# Browser demo: open index.html (no server needed)
```

Example output for the first command:

```text
HIGH RISK  score=70/100
  +12  urgency pressure: urgent
  +18  credential request: password
  +10  high-abuse TLD: paypal-secure-login.xyz
  +8   hyphen-stuffed domain: paypal-secure-login.xyz
  +22  brand impersonation: 'paypal' appears in paypal-secure-login.xyz, not its real domain
```

## Tests

```bash
python3 -m pytest -q
```

8 tests in `test_phishlens.py` (plain asserts): classic and Chinese phishing
messages, benign messages staying low-risk, shortener/IP hosts, score
capping with explanations, `@`-authority and homograph hosts, and link-text
mismatch / attachment lures.

Verified 2026-12-26 on Python 3.12.3: **8/8 passed** (run locally with a
plain-assert runner executing each `test_*` function; pytest itself was not
installed in that environment, and `python3 -m unittest discover` does not
collect plain-assert tests).

## Limitations

- Rule-based, not a classifier or a threat-intelligence feed: novel lures
  with none of the known signals will score low. A low score means "no known
  signals found", never a guarantee of safety.
- It never fetches URLs, so it cannot see where a link ultimately lands,
  what a page contains, or whether a domain was registered yesterday.
- Keyword lists cover English and Chinese; other languages are largely
  uncovered. Legitimate urgent messages (real bank alerts, deadlines) can
  score points — read the signals, not just the number.

## Links

- Devpost: https://devpost.com/software/phishlens-wjcdh9
- Repository: https://github.com/12Linli/phishlens

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 OYOLO.

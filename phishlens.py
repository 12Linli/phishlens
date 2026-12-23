#!/usr/bin/env python3
"""PhishLens — explainable, offline phishing scorer (GenHacks AI/Cybersecurity track).

No network, no API key, no data leaves the device. Every point of risk is
traced to a named signal so a student can learn *why* a message is risky,
instead of trusting a black-box verdict.
"""
from __future__ import annotations
import argparse, json, re, sys
from dataclasses import dataclass, field
from urllib.parse import urlparse

URGENCY = ["urgent", "immediately", "act now", "within 24 hours", "account will be closed",
           "suspended", "verify now", "final warning", "expires today", "limited time",
           "立即", "马上处理", "账户将被冻结", "账户异常", "逾期", "最后通知", "限时"]
CREDENTIAL = ["password", "otp", "one-time code", "verification code", "pin code",
              "seed phrase", "private key", "sign in to verify", "confirm your identity",
              "验证码", "密码", "助记词", "私钥", "身份验证", "刷脸验证"]
MONEY = ["gift card", "wire transfer", "crypto", "bitcoin", "refund pending",
         "you won", "prize", "claim your reward", "tax refund",
         "中奖", "领取奖励", "退税", "刷单", "垫付", "安全账户"]
BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix", "binance",
          "coinbase", "bank", "steam", "instagram", "whatsapp"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd"}
RISKY_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".loan", ".work", ".gq", ".tk"}

@dataclass
class Report:
    score: int = 0
    signals: list = field(default_factory=list)
    def add(self, points: int, name: str, detail: str):
        self.score += points
        self.signals.append({"points": points, "signal": name, "detail": detail})
    @property
    def verdict(self) -> str:
        return "HIGH RISK" if self.score >= 50 else "SUSPICIOUS" if self.score >= 25 else "LOW RISK"
    def to_dict(self):
        return {"score": min(self.score, 100), "verdict": self.verdict, "signals": self.signals}

def _urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s<>\")]+|www\.[^\s<>\")]+", text, flags=re.I)

def analyze(text: str) -> Report:
    r, low = Report(), text.lower()
    for label, words, pts in [("urgency pressure", URGENCY, 12),
                              ("credential request", CREDENTIAL, 18),
                              ("money lure", MONEY, 12)]:
        hits = [w for w in words if w in low]
        if hits:
            r.add(min(pts * len(hits), pts * 2), label, ", ".join(hits[:3]))
    if re.search(r"\b(dear customer|dear user|valued member)\b", low):
        r.add(8, "generic greeting", "no personal name used")
    for raw in _urls(text):
        host = (urlparse(raw if "://" in raw else "http://" + raw).hostname or "").lower()
        if not host:
            continue
        if host in SHORTENERS:
            r.add(15, "URL shortener", f"{host} hides the real destination")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            r.add(20, "IP-address host", f"{host} instead of a domain name")
        if "xn--" in host:
            r.add(20, "punycode host", f"{host} may imitate a known brand")
        if any(host.endswith(t) for t in RISKY_TLDS):
            r.add(10, "high-abuse TLD", host)
        if host.count("-") >= 2:
            r.add(8, "hyphen-stuffed domain", host)
        if host.count(".") >= 3:
            r.add(8, "deep subdomain chain", host)
        for b in BRANDS:
            if b in host and not host.endswith(b + ".com"):
                r.add(22, "brand impersonation", f"'{b}' appears in {host}, not its real domain")
                break
    # Attachment lure: executable/double-extension attachments (EN + 中文)
    if re.search(r"\.(exe|scr|bat|js|jar|hta|iso|img)\b|double extension|open the attached|附件.*(打开|下载|运行)", low):
        r.add(14, "attachment lure", "executable or pressured attachment; verify sender out-of-band")
    # Display-text vs real-link mismatch: [paypal.com](https://evil.example)
    for shown, href in re.findall(r"\[([^\]]+)\]\((https?://[^)]+)\)", text):
        shown_host = re.sub(r"^https?://", "", shown.strip().lower()).split("/")[0]
        href_host = (urlparse(href).hostname or "").lower()
        if "." in shown_host and href_host and shown_host != href_host and not href_host.endswith("." + shown_host):
            r.add(22, "link text mismatch", f"text shows {shown_host} but link goes to {href_host}")
    for raw in _urls(text):
        # @-authority trick: https://paypal.com@evil.example/ really goes to evil
        if re.match(r"https?://[^/\s]*@", raw, flags=re.I):
            r.add(18, "@-authority trick", "text before @ is not the destination host")
        host = (urlparse(raw if "://" in raw else "http://" + raw).hostname or "")
        if any(ord(c) > 127 for c in host):
            r.add(20, "homograph host", f"{host} contains non-ASCII lookalike characters")
    if _urls(text) and any(b in low for b in BRANDS) and not r.signals:
        r.add(5, "brand + link", "brand named alongside a link; verify sender separately")
    r.score = min(r.score, 100)
    return r

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Score a message/URL for phishing signals (offline).")
    p.add_argument("text", nargs="*", help="message text; reads stdin if omitted")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    text = " ".join(a.text) or sys.stdin.read()
    rep = analyze(text)
    if a.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(f"{rep.verdict}  score={rep.score}/100")
        for s in rep.signals:
            print(f"  +{s['points']:<3} {s['signal']}: {s['detail']}")
        if not rep.signals:
            print("  no known phishing signals found (not a guarantee of safety)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

from phishlens import analyze

def test_classic_phish_is_high():
    r = analyze("URGENT: Dear customer, your PayPal account will be closed within 24 hours. "
                "Verify now and confirm your password at http://paypal-secure-login.xyz/verify")
    assert r.verdict == "HIGH RISK" and r.score >= 50
    names = {s["signal"] for s in r.signals}
    assert "brand impersonation" in names and "credential request" in names

def test_benign_message_is_low():
    r = analyze("Hi! Class moved to room 204 tomorrow. Slides are on the course page.")
    assert r.verdict == "LOW RISK" and r.score < 25

def test_shortener_and_ip_flagged():
    assert analyze("claim your reward here http://bit.ly/abc").score >= 15
    assert analyze("login at http://192.168.1.1/verify your otp").score >= 20

def test_score_capped_and_explained():
    r = analyze("urgent immediately act now password otp seed phrase gift card bitcoin "
                "http://xn--pypal-4ve.example.top/a")
    assert r.score <= 100 and len(r.signals) >= 3
    assert all(s["detail"] for s in r.signals)

def test_chinese_phish_flagged():  # added 2026-12-22
    r = analyze("【最后通知】您的账户异常，账户将被冻结，请立即提供验证码并转账到安全账户")
    assert r.score >= 25
    names = {s["signal"] for s in r.signals}
    assert "credential request" in names and "urgency pressure" in names

def test_chinese_benign_is_low():
    r = analyze("同学们好，明天下午三点在教室204开班会，请带上学生证。")
    assert r.verdict == "LOW RISK"


def test_at_authority_and_homograph_flagged():  # added 2026-12-23
    r = analyze("Sign in at https://paypal.com@evil-login.example/verify")
    assert "at-authority" not in str(r.signals)  # signal name uses @ form below
    assert any(s["signal"] == "@-authority trick" for s in r.signals)
    r2 = analyze("login https://p\u0430ypal.example/verify")  # Cyrillic а
    assert any(s["signal"] == "homograph host" for s in r2.signals)

def test_link_text_mismatch_and_attachment_lure():
    r = analyze("Check [paypal.com](https://secure-check.example/login) now")
    assert any(s["signal"] == "link text mismatch" for s in r.signals)
    r2 = analyze("Please open the attached invoice.exe and enable macros")
    assert any(s["signal"] == "attachment lure" for s in r2.signals)
    assert analyze("Slides attached as PDF for tomorrow.").verdict == "LOW RISK"

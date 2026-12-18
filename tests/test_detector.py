from pathlib import Path

from phishdetect import virustotal
from phishdetect.analyzer import analyze
from phishdetect.checks import check_url, check_sender
from phishdetect.parser import parse_email

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_paypal_sample_is_phishing():
    r = analyze((SAMPLES / "phishing_paypal.eml").read_bytes())
    assert r.verdict == "Phishing"
    msgs = " ".join(f.message for f in r.findings)
    assert "imitation of paypal" in msgs
    assert "double extension" in msgs
    assert "Link text shows" in msgs


def test_safe_sample_is_safe():
    r = analyze((SAMPLES / "safe_meeting.eml").read_bytes())
    assert r.verdict == "Looks safe", [f.message for f in r.findings]


def test_plain_text_without_headers():
    r = analyze((SAMPLES / "phishing_plain_text.txt").read_text())
    assert not r.email.has_headers
    assert r.verdict in {"Phishing", "Suspicious"}


def test_gmail_sender_not_blindly_trusted():
    # The original guide trusted every gmail.com sender.
    e = parse_email(b'From: "Microsoft Support" <ms.helpdesk2026@gmail.com>\nSubject: hi\n\nReset your Microsoft password')
    assert any("microsoft" in f.message for f in check_sender(e))


def test_url_checks():
    assert any("IP address" in f.message for f in check_url("http://192.168.10.5/login"))
    assert any("shortener" in f.message for f in check_url("https://bit.ly/abc"))
    assert check_url("https://www.paypal.com/signin") == []


def test_vt_url_id_matches_v3_format():
    # VirusTotal v3 uses unpadded url-safe base64 of the URL
    assert virustotal.url_id("http://www.example.com/") == "aHR0cDovL3d3dy5leGFtcGxlLmNvbS8"


def test_ml_model_loads_and_scores():
    r = analyze("Your account has been suspended, verify your password now at http://x.top/login")
    assert r.ml_probability is not None and r.ml_probability > 0.5

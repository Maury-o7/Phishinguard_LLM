import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from phishguard import analyze
from phishguard.heuristics import analyze_url
from phishguard.email_parser import parse_email, email_signals

S = os.path.join(os.path.dirname(__file__), "..", "eval", "samples")


def names(sigs): return {s[0] for s in sigs}


def test_lookalike_and_leet():
    assert "lookalike_domain" in names(analyze_url("http://paypa1-secure-login.top/x")["signals"])
    assert "lookalike_domain" in names(analyze_url("http://rnicrosoft-support.com")["signals"])


def test_no_false_positive_on_official_and_substrings():
    for u in ["https://www.paypal.com/signin", "https://pineapple.com", "https://login.microsoftonline.com", "https://www.amazon.co.uk/"]:
        assert analyze_url(u)["score"] <= 0.15, u


def test_subdomain_trick():
    assert "brand_in_unofficial_domain" in names(analyze_url("https://secure.paypal.com.evil-site.xyz/")["signals"])


def test_email_signals():
    e = parse_email(open(os.path.join(S, "e_p1.eml"), "rb").read())
    n = names(email_signals(e))
    assert {"reply_to_mismatch", "spf_failed", "display_name_brand_spoof", "link_text_href_mismatch"} <= n


def test_prompt_injection_flagged():
    e = parse_email(open(os.path.join(S, "e_p2.eml"), "rb").read())
    assert "ai_prompt_injection_attempt" in names(email_signals(e))


def test_heuristic_only_pipeline():
    bad = analyze(email=open(os.path.join(S, "e_p1.eml"), "rb").read())
    good = analyze(email=open(os.path.join(S, "e_b1.eml"), "rb").read())
    assert bad.verdict in ("phishing", "suspicious") and good.verdict == "likely_legitimate"


# ---- regression tests: screenshot-only phishing (e.g. the "mailbox 99% full / Syrinx Cloud" email) ----------------
from PIL import Image

_EXTRACT = {"sender_name": "Syrinx Cloud-System", "sender_address": "irnischoenwiese@docstoreinternal.net",
            "recipient": "Student@jaguar.tamu.edu", "links": [{"text": "Clean Up Mail", "href": None}],
            "body_text": "Office365 Syrinx Cloud. your Student@jaguar.tamu.edu is 99% full. messages not to be delivered. regain your access. Clean Up Mail"}


class FakeGemini:
    def __init__(self, risk): self.risk = risk

    def generate_json(self, prompt, images=(), search=False, system=None):
        if search:
            return {"per_domain": {"docstoreinternal.net": "not_official"}}, []
        return {"brand": "Microsoft Office 365", "claimed_domain_candidates": ["microsoft.com"], "extracted": _EXTRACT,
                "llm_risk": self.risk, "red_flags": [{"flag": "x", "evidence": "y", "why_it_matters": "z"}]}, []


def test_mailbox_full_email_text_is_flagged_without_llm():
    r = analyze(email=open(os.path.join(S, "e_p3_mailbox_full.eml"), "rb").read())
    assert {"email:mailbox_quota_lure", "email:external_sender_claims_mailbox_authority",
            "email:brand_header_sender_mismatch"} <= names(r.signals)
    assert r.verdict in ("suspicious", "phishing") and r.risk_if_clicked


def test_screenshot_only_can_reach_phishing():
    """Old fusion capped screenshot-only input at 0.65 => never 'phishing' even when Gemini was 95% sure."""
    r = analyze(images=[Image.new("RGB", (10, 10))], client=FakeGemini(0.95), use_search=False)
    assert r.verdict == "phishing" and r.risk_score >= 0.85


def test_weak_llm_is_overruled_by_local_evidence():
    r = analyze(images=[Image.new("RGB", (10, 10))], client=FakeGemini(0.3), use_search=False)
    assert r.verdict == "phishing"


def test_screenshot_without_gemini_is_not_a_false_all_clear():
    assert analyze(images=[Image.new("RGB", (10, 10))]).verdict == "unknown"


def test_report_explains_risk_of_clicking():
    r = analyze(images=[Image.new("RGB", (10, 10))], client=FakeGemini(0.95), use_search=False)
    assert r.risk_if_clicked and r.what_to_do and r.reasons

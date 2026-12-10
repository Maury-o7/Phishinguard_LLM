"""Orchestrates heuristics + Gemini (multimodal brand ID -> search-grounded domain verification) + score fusion."""
from dataclasses import dataclass, field

from . import prompts
from .email_parser import _domain_of, brand_key, email_signals, noisy_or, parse_email
from .heuristics import BRANDS, analyze_url, registered_domain


@dataclass
class Report:
    verdict: str = "unknown"
    risk_score: float = 0.0
    heuristic_score: float = 0.0
    llm_risk: float | None = None
    brand: str | None = None
    attack_type: str = ""
    domain_check: dict = field(default_factory=dict)
    red_flags: list = field(default_factory=list)      # short strings, for compact display
    reasons: list = field(default_factory=list)        # [{"flag","evidence","why_it_matters"}] from Gemini
    risk_if_clicked: list = field(default_factory=list)
    what_to_do: list = field(default_factory=list)
    extracted: dict = field(default_factory=dict)      # what Gemini read off a screenshot (sender, links, ...)
    signals: list = field(default_factory=list)
    sources: list = field(default_factory=list)
    explanation: str = ""
    recommendation: str = ""
    llm_calls: int = 0
    note: str = ""

    def to_dict(self):
        return self.__dict__.copy()


def _num(v, default):
    """Parse a 0-1 number from LLM output. Keeps a legitimate 0.0 (the old `x or 0.5` turned 0.0 into 0.5)."""
    try:
        return min(1.0, max(0.0, float(v)))
    except (TypeError, ValueError):
        return default


def _verdict(r):
    return "phishing" if r >= 0.70 else "suspicious" if r >= 0.40 else "likely_legitimate"


RECOMMEND = {
    "phishing": "Do NOT click links, open attachments or reply. Report it (e.g. reportphishing@apwg.org / your IT team) and delete it. "
                "If you already entered credentials, change that password and enable MFA immediately.",
    "suspicious": "Treat with caution. Do not use the provided links - go to the organisation's site by typing the address yourself "
                  "or via its official app, and confirm with the sender through a separate channel.",
    "likely_legitimate": "No strong phishing indicators found, but no tool is perfect. Still avoid entering credentials via links in messages.",
    "unknown": "This could not be analysed (a screenshot needs Gemini to be read). That is NOT a clean result - "
               "do not click anything in the message until it has been checked.",
}

# Used only when Gemini did not supply its own (or is unavailable), so the user still learns what the danger is.
RISKS = {
    "credential_harvesting": [
        "The link would most likely open a fake sign-in page that imitates {brand}. Anything you type there (username, password, MFA code) goes straight to the attacker.",
        "With your password the attacker can read and send email as you, and reset passwords on other accounts tied to that mailbox.",
        "Your account could be used to send the same scam to your contacts, so it spreads under your name.",
        "Attackers often add hidden mail-forwarding rules or their own MFA device, so they keep access even after you change your password.",
        "Personal, school or financial information stored in the account could be stolen or sold.",
    ],
    "malware": [
        "Clicking or opening the file could silently install malware (spyware, a keylogger or ransomware) on your device.",
        "Malware can capture passwords and banking details, or lock your files until you pay.",
        "An infected device can be used to attack other people on the same network.",
    ],
    "payment_fraud": [
        "You could be tricked into paying money or sharing card/bank details to a criminal.",
        "Payments made this way are usually irreversible, and card details can be reused for more fraud.",
    ],
    "other": [
        "The link could lead to a fake page that collects your personal information or installs unwanted software.",
        "Even just opening it can confirm to the attacker that your address is active, leading to more targeted scams.",
    ],
}
WHAT_TO_DO = [
    "Don't click anything in the message, and don't reply.",
    "Report it to your IT/security team (or use your email's Report phishing button), then delete it.",
    "If you already clicked or typed a password: change that password right away from a trusted device, turn on MFA, "
    "and tell your IT help desk so they can check your account.",
]
CRED_SIGNS = ("credential_request", "mailbox_quota_lure", "brand_", "lookalike", "display_name_brand", "link_text_href")


def _pretty(name):
    """'email:mailbox_quota_lure' / 'url[x.com]:suspicious_tld' -> 'mailbox quota lure' / 'suspicious tld'."""
    return name.split(":", 1)[-1].replace("_", " ")


def _flag_text(f):
    if isinstance(f, dict):
        t, ev = str(f.get("flag") or "").strip(), str(f.get("evidence") or "").strip()
        return f"{t}: {ev}" if t and ev else (t or ev)
    return str(f)


def _pseudo_email(ex):
    """Build an email dict (same shape as email_parser.parse_email) from what Gemini transcribed off a screenshot,
    so the deterministic email checks can run on screenshots too."""
    links = [(l.get("href") or "", l.get("text") or "") for l in ex.get("links") or [] if isinstance(l, dict)]
    return {"subject": str(ex.get("subject") or ""), "from_name": str(ex.get("sender_name") or ""),
            "from_addr": str(ex.get("sender_address") or "").strip("<> "), "to_addr": str(ex.get("recipient") or "").strip("<> "),
            "reply_to": "", "return_path": "", "auth": "", "text": str(ex.get("body_text") or ""),
            "html_links": [(h, t) for h, t in links if h.startswith("http")], "attachments": [],
            "urls": [h for h, _ in links if h.startswith("http")]}


def analyze(url=None, email=None, images=(), client=None, use_search=True) -> Report:
    """url: str | email: bytes/str (.eml or pasted text) | images: list of PIL.Image | client: GeminiClient or None."""
    rep = Report()
    sigs, urls, domains, artifacts = [], [], set(), []
    url_results, seen_urls = [], set()
    sender_domains = set()

    def add_urls(new):
        for u in new:
            if u and u not in seen_urls and len(url_results) < 20:
                seen_urls.add(u)
                r = analyze_url(u)
                url_results.append(r)
                sigs.extend((f"url[{r['domain']}]:{n}", w, d) for n, w, d in r["signals"])
                if r["domain"]:
                    domains.add(r["domain"])

    def rescore():
        url_scores = [r["score"] for r in url_results]
        email_score = noisy_or([w for n, w, _ in sigs if n.startswith("email:")])
        rep.heuristic_score = round(max([email_score] + url_scores + [noisy_or(sorted(url_scores + [email_score])[-2:])]), 3)
        rep.signals = sigs
        rep.red_flags = [f"{_pretty(n)} ({d})" if d else _pretty(n) for n, w, d in sorted(sigs, key=lambda x: -x[1])[:8]]

    if url:
        artifacts.append(f"URL: {url}")
        add_urls([url])
    if email:
        e = parse_email(email)
        sigs += [("email:" + n, w, d) for n, w, d in email_signals(e)]
        add_urls(e["urls"])
        if _domain_of(e["from_addr"]):
            domains.add(_domain_of(e["from_addr"]))
            sender_domains.add(_domain_of(e["from_addr"]))
        artifacts.append(f"EMAIL From: {e['from_name']} <{e['from_addr']}> | To: {e['to_addr']} | Reply-To: {e['reply_to']} | Subject: {e['subject']}\n"
                         f"Attachments: {e['attachments']}\nBody:\n{e['text'][:4000]}\nLinks: {e['html_links'][:15] or e['urls'][:15]}")
    rescore()
    heur_brands = [r["impersonated_brand"] for r in url_results if r["impersonated_brand"]]

    risk = rep.heuristic_score
    mismatch = False
    if client and (artifacts or images):
        try:
            data, _ = client.generate_json(prompts.PHASE1.format(artifacts="\n\n".join(artifacts) or "(screenshot only)"),
                                           images=images, system=prompts.SYSTEM)
            rep.llm_calls += 1
            if data.get("_parse_error"):
                raise ValueError("Gemini returned output that is not valid JSON")
            rep.llm_risk = _num(data.get("llm_risk"), 0.5)
            rep.brand = data.get("brand") or (heur_brands[0] if heur_brands else None)
            rep.attack_type = str(data.get("attack_type") or "")
            raw_flags = [f for f in data.get("red_flags", []) if f]
            rep.reasons = [f for f in raw_flags if isinstance(f, dict)]
            rep.explanation = data.get("explanation", "") or ""
            rep.risk_if_clicked = [str(x) for x in data.get("risk_if_clicked") or []]
            rep.what_to_do = [str(x) for x in data.get("what_to_do") or []]

            # ---- Screenshot path: run the same deterministic checks on what Gemini read off the image ----------
            ex = data.get("extracted") if isinstance(data.get("extracted"), dict) else {}
            rep.extracted = ex
            if images and not email and (ex.get("sender_address") or ex.get("body_text")):
                e2 = _pseudo_email(ex)
                sigs += [("email:" + n, w, d) for n, w, d in email_signals(e2)]
                add_urls(e2["urls"])
                if _domain_of(e2["from_addr"]):
                    sender_domains.add(_domain_of(e2["from_addr"]))
                    domains.add(_domain_of(e2["from_addr"]))
            # The brand the message claims vs. the domain it really came from (works for emails and screenshots)
            bk = brand_key(rep.brand)
            if bk:
                for d in sorted(sender_domains):
                    if d not in BRANDS[bk]:
                        sigs.append(("email:brand_sender_mismatch", 0.50, f"claims to be {bk}, sent from {d}"))
                        break
            rescore()

            rep.red_flags += [t for t in map(_flag_text, raw_flags) if t not in rep.red_flags]
            cands = [d for d in data.get("claimed_domain_candidates", []) if isinstance(d, str) and "." in d]
            candidates = sorted(domains | {registered_domain(d) for d in cands})
            if rep.brand and candidates and use_search:
                try:
                    d2, src = client.generate_json(prompts.PHASE2.format(brand=rep.brand, domains=", ".join(candidates)),
                                                   search=True, system=prompts.SYSTEM)
                    rep.llm_calls += 1
                    rep.domain_check, rep.sources = d2, src
                    per = {registered_domain(str(k).lower().replace("https://", "").replace("http://", "").strip("/ ")): v
                           for k, v in (d2.get("per_domain", {}) or {}).items()}
                    observed = {registered_domain(r["host"]) for r in url_results} | sender_domains
                    mismatch = any(per.get(d) == "not_official" for d in observed if d)
                    if mismatch:
                        rep.red_flags.insert(0, f"domain does not belong to claimed brand '{rep.brand}' (verified via Google Search)")
                except Exception as sx:  # search verification is a bonus: keep the main analysis if it fails or times out
                    rep.note = f"Google Search domain check skipped ({str(sx)[:120]}); result is based on the main analysis."
            llm_risk = rep.llm_risk
            if mismatch:
                llm_risk = max(llm_risk, 0.85)
            # Old fusion was 0.35*heuristic + 0.65*llm, which can never exceed 0.65 when the heuristic score is 0
            # (e.g. every screenshot) - so even a 100%-sure Gemini could only ever say "suspicious". Now a confident
            # LLM is trusted on its own, and the blend is only used for the uncertain middle.
            risk = max(0.35 * rep.heuristic_score + 0.65 * llm_risk, 0.9 * llm_risk if llm_risk >= 0.75 else 0.0)
            if rep.heuristic_score >= 0.8 or mismatch:
                risk = max(risk, 0.80)
        except Exception as ex_:  # bad key, retired model, quota, malformed output: fall back to heuristics
            rep.note = f"Gemini analysis unavailable ({str(ex_)[:200]}). Showing the heuristic result only."
            rep.llm_risk, rep.brand, rep.domain_check, rep.sources, rep.explanation = None, None, {}, [], ""
            rep.reasons, rep.risk_if_clicked, rep.what_to_do, rep.attack_type, rep.extracted = [], [], [], "", {}
            risk, mismatch = rep.heuristic_score, False
    rep.risk_score = round(risk, 3)
    rep.verdict = _verdict(rep.risk_score)
    if images and not (url or email) and rep.llm_risk is None:
        # Nothing to run heuristics on without Gemini reading the image: "no signals" would be a false all-clear.
        rep.verdict = "unknown"
        rep.note = rep.note or "Screenshots can only be analysed with Gemini (no API key / Gemini turned off)."
    rep.recommendation = RECOMMEND[rep.verdict]
    if rep.verdict in ("phishing", "suspicious"):
        if not rep.attack_type or rep.attack_type == "none":
            rep.attack_type = "credential_harvesting" if any(c in n for n, _, _ in sigs for c in CRED_SIGNS) else \
                "malware" if any("risky_attachment" in n for n, _, _ in sigs) else "other"
        if not rep.risk_if_clicked:
            rep.risk_if_clicked = [t.format(brand=rep.brand or "a trusted service")
                                   for t in RISKS.get(rep.attack_type, RISKS["other"])]
        if not rep.what_to_do:
            rep.what_to_do = list(WHAT_TO_DO)
    if not rep.explanation:
        if rep.verdict == "unknown":
            rep.explanation = "No analysis was possible. " + rep.note
        else:
            rep.explanation = ("Heuristic-only analysis (no LLM). " +
                               ("Signals: " + "; ".join(rep.red_flags[:4]) if rep.red_flags else "No suspicious signals."))
    return rep

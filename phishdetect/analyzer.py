"""Run every check and combine them into one report."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import virustotal
from .checks import ALL_CHECKS, Finding, extract_urls
from .model import phishing_probability
from .parser import ParsedEmail, parse_email

MAX_VT_LOOKUPS = 4  # free VirusTotal keys allow 4 lookups a minute


@dataclass
class Report:
    email: ParsedEmail
    findings: list[Finding]
    urls: list[str]
    rule_score: int
    ml_probability: float | None
    vt_results: list[virustotal.VTResult] = field(default_factory=list)
    score: int = 0
    verdict: str = ""

    @property
    def by_category(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {}
        for f in self.findings:
            out.setdefault(f.category, []).append(f)
        return out


def _verdict(score: int) -> str:
    if score >= 60:
        return "Phishing"
    if score >= 30:
        return "Suspicious"
    return "Looks safe"


def analyze(raw: bytes | str, vt_api_key: str | None = None, use_ml: bool = True) -> Report:
    email = parse_email(raw)
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(email))

    urls = [u for u, _ in extract_urls(email)]

    vt_results: list[virustotal.VTResult] = []
    if vt_api_key:
        for url in urls[:MAX_VT_LOOKUPS]:
            res = virustotal.check_url(url, vt_api_key)
            vt_results.append(res)
            if res.status == "malicious":
                findings.append(Finding("Links", 50, f"VirusTotal: {res.malicious} security engines flag this link as malicious: {url[:70]}"))
            elif res.status == "suspicious":
                findings.append(Finding("Links", 20, f"VirusTotal: {res.suspicious} engines flag this link as suspicious: {url[:70]}"))

    rule_score = min(100, sum(f.weight for f in findings))

    ml_prob = phishing_probability(email.subject + "\n" + email.visible_text) if use_ml else None

    # Combine: the rules explain *why*, the model catches wording the rules miss.
    # Use 60% rules + 40% model, but never let the model pull down a strong rule hit.
    if ml_prob is None:
        score = rule_score
    else:
        blended = round(0.6 * rule_score + 0.4 * ml_prob * 100)
        score = max(blended, rule_score if rule_score >= 60 else 0)
    score = max(0, min(100, score))

    return Report(email, findings, urls, rule_score, ml_prob, vt_results, score, _verdict(score))

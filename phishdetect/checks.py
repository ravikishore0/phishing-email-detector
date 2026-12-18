"""Rule-based checks. Each check returns a list of Findings with a weight.

Weights are rough guesses at how strongly each sign points to phishing.
They add up to a 0-100 rule score.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .parser import ParsedEmail, domain_of


@dataclass
class Finding:
    category: str  # "Sender", "Links", "Content", "Attachments"
    weight: int  # how many points this adds to the risk score
    message: str


# --- reference lists -------------------------------------------------------

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id", "t.ly", "v.gd", "lnkd.in",
}

# TLDs that show up far more often in phishing than in normal mail.
RISKY_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "tk", "ml", "cf", "ga", "work",
    "rest", "country", "kim", "loan", "men", "support", "live", "icu", "buzz", "cam",
}

FREE_MAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com",
    "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
    "zoho.com", "rediffmail.com",
}

# Brand name -> domains that legitimately belong to it.
BRANDS = {
    "paypal": ["paypal.com"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "office365": ["office.com", "microsoft.com", "microsoftonline.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"],
    "netflix": ["netflix.com"],
    "google": ["google.com", "gmail.com", "youtube.com"],
    "facebook": ["facebook.com", "meta.com", "fb.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "coinbase": ["coinbase.com"],
}

URGENCY = [
    "urgent", "immediately", "within 24 hours", "within 48 hours", "act now", "final notice",
    "account will be suspended", "account has been suspended", "account suspended", "limited time",
    "unusual activity", "unusual sign-in", "suspicious activity", "verify your account",
    "confirm your identity", "your account will be closed", "failure to", "last warning",
]
CREDENTIAL_ASKS = [
    "password", "login details", "log in to", "sign in to", "verify your", "update your payment",
    "billing information", "credit card", "social security", "ssn", "bank account", "otp",
    "one-time password", "pin number", "security question", "confirm your details",
]
MONEY_BAIT = [
    "you have won", "you've won", "winner", "lottery", "claim your prize", "gift card", "refund",
    "inheritance", "wire transfer", "bitcoin", "crypto", "invoice attached", "payment overdue",
]
GENERIC_GREETINGS = ["dear customer", "dear user", "dear client", "dear account holder", "dear member", "dear valued"]

RISKY_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "wsf", "hta", "msi",
    "jar", "ps1", "lnk", "iso", "img", "html", "htm", "shtml", "svg", "docm", "xlsm", "pptm",
    "one", "cab", "reg",
}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "ace"}

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'()\[\]{}]+""", re.IGNORECASE)


# --- helpers ---------------------------------------------------------------

def registered_domain(host: str) -> str:
    """Very small version of 'example.co.uk' -> 'example.co.uk', 'a.b.example.com' -> 'example.com'."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_brand_domain(host: str, brand: str) -> bool:
    reg = registered_domain(host)
    return any(reg == d or host.endswith("." + d) or host == d for d in BRANDS[brand])


_TEXT_ALIASES = {"bankofamerica": "bank of america", "wellsfargo": "wells fargo", "office365": "office 365"}


def _brands_mentioned(text: str) -> set[str]:
    """Brands named as whole words in normal text (so 'this big' doesn't match 'sbi')."""
    low = text.lower()
    found = set()
    for b in BRANDS:
        names = {b, _TEXT_ALIASES.get(b, b)}
        if any(re.search(rf"\b{re.escape(n)}\b", low) for n in names):
            found.add(b)
    return found


def _brands_in_host(host: str) -> set[str]:
    """Brands that appear anywhere inside a domain name, e.g. 'paypal-secure-login.com'."""
    squashed = re.sub(r"[^a-z0-9]", "", host.lower())
    return {b for b in BRANDS if len(b) >= 5 and b in squashed}


def _normalize_lookalikes(s: str) -> str:
    return s.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})).replace("rn", "m").replace("vv", "w")


def lookalike_brand(host: str) -> tuple[str, str] | None:
    """('paypal', 'imitation') for paypa1.com, ('paypal', 'contains') for paypal-login.com, else None."""
    reg = registered_domain(host)
    if any(reg in domains for domains in BRANDS.values()):
        return None
    label = re.sub(r"[^a-z0-9]", "", reg.split(".")[0])
    norm = _normalize_lookalikes(label)
    for brand in BRANDS:
        if len(brand) < 5 and norm != brand:
            continue  # short names like 'sbi' match too many random domains
        if brand not in label and brand in norm:
            return brand, "imitation"
        if brand in label:
            return brand, "contains"
    return None


def extract_urls(email: ParsedEmail) -> list[tuple[str, str]]:
    """Return (url, link_text) pairs. link_text is empty for URLs found in plain text."""
    found: dict[str, str] = {}
    if email.html_body:
        soup = BeautifulSoup(email.html_body, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.lower().startswith(("http://", "https://", "www.")):
                found.setdefault(href, a.get_text(" ", strip=True))
        for m in URL_RE.findall(soup.get_text(" ")):
            found.setdefault(m.rstrip(".,;:!?"), "")
    for m in URL_RE.findall(email.text_body):
        found.setdefault(m.rstrip(".,;:!?"), "")
    return list(found.items())


def host_of(url: str) -> str:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        host = ""
    return host.lower()


# --- checks ----------------------------------------------------------------

def check_sender(email: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    if not email.has_headers:
        return out
    dom = email.from_domain
    name = email.from_name or ""

    if not email.from_address:
        out.append(Finding("Sender", 10, "The email has no readable sender address."))
        return out

    # Display name pretends to be a brand, but the address is not that brand's domain.
    for brand in _brands_mentioned(name):
        if not _is_brand_domain(dom, brand):
            out.append(Finding("Sender", 25, f'Sender name says "{name}" but the address is from {dom}, not {brand}.'))
            break

    # Display name contains a different email address than the real one.
    shown = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", name)
    if shown and shown[0].lower() != email.from_address:
        out.append(Finding("Sender", 20, f"Sender name shows {shown[0]} but the real address is {email.from_address}."))

    # Lookalike domain, e.g. paypa1.com or rnicrosoft.com
    hit = lookalike_brand(dom)
    if hit and hit[1] == "imitation":
        out.append(Finding("Sender", 30, f"Sender domain {dom} looks like an imitation of {hit[0]} (swapped letters or numbers)."))
    elif hit:
        out.append(Finding("Sender", 15, f"Sender domain {dom} contains the brand name '{hit[0]}' but is not its official domain."))

    if email.reply_to and domain_of(email.reply_to) != dom:
        out.append(Finding("Sender", 15, f"Replies go to {email.reply_to}, a different domain than the sender ({dom})."))

    if email.return_path and registered_domain(domain_of(email.return_path)) != registered_domain(dom):
        out.append(Finding("Sender", 5, f"Return-Path ({email.return_path}) does not match the sender domain."))

    auth = email.auth_results.lower()
    for mech in ("spf", "dkim", "dmarc"):
        if re.search(rf"\b{mech}=(fail|softfail|permerror)", auth):
            out.append(Finding("Sender", 20 if mech == "dmarc" else 12, f"{mech.upper()} check failed: the sender may be forged."))

    if dom in FREE_MAIL and _brands_mentioned(email.subject + " " + email.visible_text[:500]):
        out.append(Finding("Sender", 10, f"Message talks about a company but was sent from a free {dom} account."))

    if dom.split(".")[-1] in RISKY_TLDS:
        out.append(Finding("Sender", 10, f"Sender domain uses the .{dom.split('.')[-1]} ending, which is common in phishing."))
    return out


def check_url(url: str, link_text: str = "") -> list[Finding]:
    out: list[Finding] = []
    host = host_of(url)
    short = url if len(url) <= 70 else url[:67] + "..."
    if not host:
        return out

    try:
        ipaddress.ip_address(host)
        out.append(Finding("Links", 25, f"Link goes to a bare IP address instead of a name: {short}"))
    except ValueError:
        pass

    if host in URL_SHORTENERS or registered_domain(host) in URL_SHORTENERS:
        out.append(Finding("Links", 12, f"Link uses a URL shortener that hides the real destination: {short}"))
    if "xn--" in host:
        out.append(Finding("Links", 20, f"Link uses punycode (letters that can imitate a real site): {short}"))
    if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
        out.append(Finding("Links", 20, f"Link has an '@' that hides the real site: {short}"))
    if host.split(".")[-1] in RISKY_TLDS:
        out.append(Finding("Links", 10, f"Link uses the .{host.split('.')[-1]} ending, common in phishing: {short}"))
    if host.count(".") >= 4:
        out.append(Finding("Links", 8, f"Link has an unusually deep subdomain: {short}"))
    if url.lower().startswith("http://"):
        out.append(Finding("Links", 4, f"Link is not encrypted (http, not https): {short}"))

    hit = lookalike_brand(host)
    if hit and hit[1] == "imitation":
        out.append(Finding("Links", 30, f"Link goes to {registered_domain(host)}, an imitation of {hit[0]}: {short}"))
    else:
        for brand in _brands_in_host(host):
            if not _is_brand_domain(host, brand):
                out.append(Finding("Links", 20, f"Link mentions {brand} but is not on {brand}'s real domain: {short}"))
                break

    # The text a person sees shows one site, but the link goes elsewhere.
    shown = URL_RE.search(link_text or "")
    if shown:
        shown_host = host_of(shown.group(0))
        if shown_host and registered_domain(shown_host) != registered_domain(host):
            out.append(Finding("Links", 30, f"Link text shows {shown_host} but actually goes to {host}."))
    return out


def check_links(email: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    for url, text in extract_urls(email):
        out.extend(check_url(url, text))
    return out


def check_content(email: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    text = (email.subject + "\n" + email.visible_text).lower()

    hits = [k for k in URGENCY if k in text]
    if hits:
        out.append(Finding("Content", min(15, 6 * len(hits)), "Pressure or urgency language: " + ", ".join(f'"{h}"' for h in hits[:4])))
    hits = [k for k in CREDENTIAL_ASKS if k in text]
    if hits:
        out.append(Finding("Content", min(15, 5 * len(hits)), "Asks about passwords, payments or personal details: " + ", ".join(f'"{h}"' for h in hits[:4])))
    hits = [k for k in MONEY_BAIT if k in text]
    if hits:
        out.append(Finding("Content", min(12, 5 * len(hits)), "Money or prize bait: " + ", ".join(f'"{h}"' for h in hits[:4])))
    hits = [g for g in GENERIC_GREETINGS if g in text]
    if hits:
        out.append(Finding("Content", 5, f'Generic greeting ("{hits[0]}") instead of your name.'))

    if email.html_body:
        soup = BeautifulSoup(email.html_body, "html.parser")
        if soup.find("form"):
            out.append(Finding("Content", 25, "The email contains a form. Real companies don't ask you to type details into an email."))
        if soup.find("input", attrs={"type": "password"}):
            out.append(Finding("Content", 25, "The email contains a password box."))
        if soup.find(["script", "iframe"]):
            out.append(Finding("Content", 15, "The email contains scripts or embedded frames."))
    return out


def check_attachments(email: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    for att in email.attachments:
        name = att.filename.lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} and ext in RISKY_EXTENSIONS | ARCHIVE_EXTENSIONS:
            out.append(Finding("Attachments", 35, f"Attachment '{att.filename}' uses a double extension to hide its real type."))
        elif ext in RISKY_EXTENSIONS:
            out.append(Finding("Attachments", 30, f"Attachment '{att.filename}' is a file type that can run code or open a fake login page."))
        elif ext in ARCHIVE_EXTENSIONS:
            out.append(Finding("Attachments", 10, f"Attachment '{att.filename}' is a compressed archive, often used to sneak malware past filters."))
    return out


ALL_CHECKS = (check_sender, check_links, check_content, check_attachments)

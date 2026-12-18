"""Turn a raw email (a .eml file or pasted text) into the parts we analyse."""

from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from bs4 import BeautifulSoup


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int


@dataclass
class ParsedEmail:
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    subject: str = ""
    text_body: str = ""
    html_body: str = ""
    auth_results: str = ""
    attachments: list[Attachment] = field(default_factory=list)
    has_headers: bool = False

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_address)

    @property
    def visible_text(self) -> str:
        """Plain text a reader would see (HTML tags removed)."""
        if self.text_body.strip():
            return self.text_body
        if self.html_body:
            return BeautifulSoup(self.html_body, "html.parser").get_text(" ", strip=True)
        return ""


def domain_of(address: str) -> str:
    address = parseaddr(address or "")[1] or (address or "")
    return address.rsplit("@", 1)[-1].strip().strip(">").lower() if "@" in address else ""


def _looks_like_headers(raw: bytes) -> bool:
    head = raw[:4000].decode("utf-8", errors="ignore").lower()
    return any(h in head for h in ("\nfrom:", "\nsubject:", "\nreceived:", "\nto:")) or head.startswith(
        ("from:", "subject:", "received:", "return-path:", "delivered-to:", "to:", "date:", "message-id:")
    )


def parse_email(raw: bytes | str) -> ParsedEmail:
    """Parse a raw email. If it has no headers we treat the whole thing as the body."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    raw = raw.replace(b"\r\n", b"\n").lstrip()

    if not _looks_like_headers(raw):
        text = raw.decode("utf-8", errors="replace")
        is_html = "<html" in text.lower() or "<a " in text.lower()
        return ParsedEmail(
            text_body="" if is_html else text,
            html_body=text if is_html else "",
        )

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    name, address = parseaddr(str(msg.get("From", "")))

    out = ParsedEmail(
        from_name=name,
        from_address=address.lower(),
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1].lower(),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        subject=str(msg.get("Subject", "") or ""),
        auth_results=" ".join(str(v) for v in msg.get_all("Authentication-Results", []) or []),
        has_headers=True,
    )

    # The original guide only read one body part. Walk every part instead, so we
    # see both the text and HTML versions and catch attachments too.
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            out.attachments.append(Attachment(filename or "(no name)", part.get_content_type(), len(payload)))
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:  # bad charset or encoding: fall back to raw bytes
            content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue
        if ctype == "text/plain":
            out.text_body += content + "\n"
        elif ctype == "text/html":
            out.html_body += content + "\n"

    return out

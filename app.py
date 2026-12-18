"""Phishing Email Detector: Streamlit web app.

Run locally:  streamlit run app.py
"""

from __future__ import annotations

import os
from pathlib import Path

import streamlit as st

from phishdetect.analyzer import analyze

SAMPLES = Path(__file__).resolve().parent / "samples"
ICONS = {"Sender": "👤", "Links": "🔗", "Content": "📝", "Attachments": "📎"}
COLORS = {"Phishing": "red", "Suspicious": "orange", "Looks safe": "green"}

st.set_page_config(page_title="Phishing Email Detector", page_icon="🎣", layout="wide")


def default_vt_key() -> str:
    try:
        return st.secrets.get("VT_API_KEY", "") or os.getenv("VT_API_KEY", "")
    except Exception:  # no secrets file
        return os.getenv("VT_API_KEY", "")


# --- sidebar ---------------------------------------------------------------
with st.sidebar:
    st.header("Settings")
    use_ml = st.toggle("Use machine learning model", value=True,
                       help="A text classifier trained on ~17,500 labelled emails.")
    server_key = default_vt_key()
    use_vt = st.toggle("Check links with VirusTotal", value=bool(server_key),
                       help="Looks up up to 4 links per email (free keys allow 4 a minute).")
    vt_key = ""
    if use_vt:
        if server_key:
            st.caption("Using the VirusTotal key set on the server.")
            vt_key = server_key
        else:
            vt_key = st.text_input("VirusTotal API key", type="password",
                                   help="Free key from virustotal.com → your profile → API key. Not stored.")
    st.divider()
    st.markdown(
        "**How it works**\n\n"
        "1. Reads the sender, subject, body, links and attachments.\n"
        "2. Runs rule checks (fake sender, lookalike domains, hidden links, urgency, risky files…).\n"
        "3. A machine learning model scores the wording.\n"
        "4. Optionally asks VirusTotal about each link.\n"
    )
    st.caption("Educational tool. Don't rely on it alone, and never paste emails with secrets you can't share.")

# --- input -----------------------------------------------------------------
st.title("🎣 Phishing Email Detector")
st.write("Upload a `.eml` file or paste an email (with or without headers) to get a phishing risk report.")

tab_upload, tab_paste, tab_sample = st.tabs(["Upload .eml", "Paste email", "Try a sample"])
raw: bytes | None = None

with tab_upload:
    up = st.file_uploader("Email file", type=["eml", "txt"],
                          help="In Gmail: open the email → ⋮ → Download message. In Outlook: File → Save As.")
    if up is not None and st.button("Analyze file", type="primary"):
        raw = up.getvalue()

with tab_paste:
    st.caption("Tip: in Gmail use ⋮ → *Show original* and paste everything, so the sender checks can run.")
    pasted = st.text_area("Email source or text", height=260, placeholder="From: ...\nSubject: ...\n\nBody...")
    if st.button("Analyze text", type="primary"):
        if pasted.strip():
            raw = pasted.encode()
        else:
            st.warning("Paste an email first.")

with tab_sample:
    names = sorted(p.name for p in SAMPLES.glob("*") if p.is_file())
    choice = st.selectbox("Sample", names)
    if choice:
        content = (SAMPLES / choice).read_text()
        with st.expander("Show sample"):
            st.code(content, language="text")
        if st.button("Analyze sample", type="primary"):
            raw = content.encode()

# --- report ----------------------------------------------------------------
if raw is not None:
    if len(raw) > 5_000_000:
        st.error("That email is larger than 5 MB. Try one without big attachments.")
        st.stop()
    with st.spinner("Analyzing…"):
        report = analyze(raw, vt_api_key=vt_key or None, use_ml=use_ml)

    st.divider()
    color = COLORS[report.verdict]
    c1, c2, c3 = st.columns(3)
    c1.markdown(f"### Verdict: :{color}[{report.verdict}]")
    c2.metric("Risk score", f"{report.score} / 100")
    c3.metric("ML phishing probability",
              "off" if report.ml_probability is None else f"{report.ml_probability:.0%}")
    st.progress(report.score / 100)

    e = report.email
    if e.has_headers:
        st.markdown(
            f"**From:** {e.from_name} `{e.from_address}`  \n"
            f"**Subject:** {e.subject or '(none)'}  \n"
            f"**Reply-To:** {e.reply_to or '(same as sender)'}  \n"
            f"**Links found:** {len(report.urls)} · **Attachments:** {len(e.attachments)}"
        )
    else:
        st.info("No email headers found, so sender checks were skipped. Paste the full original source for a better result.")

    st.subheader("Why")
    if not report.findings:
        st.success("No warning signs found by the rule checks.")
    for cat, items in report.by_category.items():
        with st.expander(f"{ICONS.get(cat, '•')} {cat} ({len(items)})", expanded=True):
            for f in sorted(items, key=lambda x: -x.weight):
                st.markdown(f"- **+{f.weight}** {f.message}")

    if report.urls:
        st.subheader("Links")
        vt_by_url = {r.url: r for r in report.vt_results}
        rows = []
        for u in report.urls:
            r = vt_by_url.get(u)
            rows.append({"Link": u, "VirusTotal": (f"{r.status}: {r.detail}" if r else "not checked")})
        st.dataframe(rows, width="stretch", hide_index=True)

    with st.expander("How the score is calculated"):
        st.write(
            f"Rule checks add up to **{report.rule_score}**. "
            + ("The final score is 60% rules + 40% ML model, and a strong rule score (60+) is never lowered by the model."
               if report.ml_probability is not None else "The ML model is off, so the score is the rule score.")
            + " 60+ = Phishing, 30–59 = Suspicious, under 30 = Looks safe."
        )

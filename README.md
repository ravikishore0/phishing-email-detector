# 🎣 Phishing Email Detector

A web app that reads an email and tells you how likely it is to be phishing, **and why**.
Upload a `.eml` file or paste an email, and you get a risk score (0–100), a verdict and a list of the warning signs it found.

## What it checks

| Area | Examples of what it flags |
|---|---|
| 👤 **Sender** | Display name says "PayPal" but the address isn't paypal.com · lookalike domains (`paypa1`, `rnicrosoft`) · Reply-To going somewhere else · SPF / DKIM / DMARC failures · brand emails sent from free Gmail/Yahoo accounts |
| 🔗 **Links** | Link text shows one site but goes to another · bare IP addresses · URL shorteners · punycode (`xn--`) · risky endings like `.xyz`, `.top`, `.click` · `@` tricks · brand names on fake domains · optional **VirusTotal** lookup |
| 📝 **Content** | Urgency ("within 24 hours", "account suspended") · requests for passwords or card details · prize/money bait · "Dear customer" · HTML forms and password boxes inside the email |
| 📎 **Attachments** | Double extensions (`invoice.pdf.exe`) · files that can run code (`.exe`, `.js`, `.html`, `.iso`, `.docm`…) · archives |
| 🤖 **ML model** | TF-IDF + Logistic Regression trained on ~17,500 real labelled emails (98% accuracy on a held-out test set) |

The final score is 60% rule checks + 40% ML model. A strong rule score (60+) is never lowered by the model.
60+ = **Phishing**, 30–59 = **Suspicious**, under 30 = **Looks safe**.

## Run it on your computer

```bash
git clone https://github.com/ravikishore0/phishing-email-detector.git
cd phishing-email-detector
pip install -r requirements.txt
streamlit run app.py
```

Then open http://localhost:8501.

## Deploy it free on Streamlit Community Cloud

1. Go to [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub.
2. Click **Create app** → **Deploy a public app from GitHub**.
3. Repository: `ravikishore0/phishing-email-detector`, branch `main`, main file `app.py`.
4. (Optional) Under **Advanced settings → Secrets**, add your VirusTotal key so every visitor gets link lookups:
   ```toml
   VT_API_KEY = "your-key-here"
   ```
5. Click **Deploy**. You get a public `*.streamlit.app` link in a minute or two.

## VirusTotal (optional)

Get a free key at [virustotal.com](https://www.virustotal.com) → your profile → **API key**.
Either paste it in the app's sidebar (not stored) or set `VT_API_KEY` as an environment variable / Streamlit secret.
The free key allows 4 lookups a minute, so the app checks at most 4 links per email.

## What was fixed from the original guide

| Original problem | Fix |
|---|---|
| VirusTotal code called the old **v2** URL (`/vtapi/v2/url/report`) with a **v3** header (`x-apikey`), so it never worked | Uses the v3 API: `GET /api/v3/urls/{base64 url id}` with `x-apikey`, and handles 404 / 401 / 429 |
| `classify_email()` used a `vectorizer` it never received → `NameError` | Vectorizer and model are saved together in one scikit-learn `Pipeline` |
| Model trained on **3** emails | Trained on ~17,500 labelled emails (`train_model.py`) |
| `gmail.com` and `yahoo.com` were "trusted" senders | No blanket trust. Free-mail senders talking about a company are flagged |
| Only read one body part, ignored attachments | Walks every MIME part: text, HTML and attachments |
| Regex missed links hidden in HTML (`<a href>`) | Reads `href`s with BeautifulSoup and compares them with the visible link text |
| Report only printed to the console | Web app with a score, verdict and explanation |

## Project layout

```
app.py                  Streamlit web app
phishdetect/parser.py   reads .eml / pasted text into sender, subject, body, attachments
phishdetect/checks.py   rule checks (sender, links, content, attachments)
phishdetect/virustotal.py  VirusTotal v3 lookup
phishdetect/model.py    loads the ML model
phishdetect/analyzer.py runs everything and builds the report
train_model.py          retrains model/phishing_model.joblib
samples/                example emails to try
tests/                  pytest tests
```

Retrain the model: `python train_model.py` (downloads the dataset automatically).

## Dataset credit

ML model trained on the "Phishing Email Detection" dataset by Cyber Cop (Kaggle), LGPL-3.0,
mirrored at [huggingface.co/datasets/zefang-liu/phishing-email-dataset](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset).

## Limits

This is a learning project. It can miss new or well-crafted phishing and can flag real emails.
Don't rely on it alone, and don't paste emails containing private information into a public deployment.

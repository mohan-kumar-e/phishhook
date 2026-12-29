---
name: phishook
description: Checks whether an email is a phishing attempt. Use when the user shares a suspicious email, its raw source (.eml or "Show original"), pasted email text, or asks "is this email real / safe / a scam?". Runs fully offline, never opens links, and returns a 0-100 risk score with the exact warning signs found.
---

# PhisHook: offline phishing email checker

PhisHook inspects an email's headers, sender, links, wording and attachments and
explains in plain words why it looks safe or dangerous. It uses only the Python
standard library and makes no network requests, so it is safe to run on any
message, including live phishing.

## When to use

- The user pastes or uploads an email and asks if it is genuine, safe or a scam.
- The user forwards a "your account will be suspended", "verify your KYC",
  invoice, delivery or prize email.
- The user wants to train colleagues or family to spot phishing using a real example.

## Step 1: get the best input you can

Raw source gives the most reliable result, because it includes SPF, DKIM and
DMARC results and the real sender address. Ask the user for it if they only
gave a screenshot or a forwarded copy:

- **Gmail:** open the email, three dots menu, "Show original", then "Download original" (or copy all text).
- **Outlook (web):** three dots menu, "View", then "View message source".
- **Outlook (desktop):** File, Properties, copy "Internet headers" plus the body.
- **Apple Mail:** View, Message, "Raw Source".
- **Yahoo Mail:** three dots menu, "View raw message".

If the user can only paste the visible text (or an SMS / WhatsApp message),
use text mode. Tell them the result is less certain because sender checks are skipped.

Never ask the user to click a link in the message, and never open its links yourself.

## Step 2: run the analyzer

Save the input to a file, then run:

```bash
# Raw email source (.eml or copied "Show original" text)
python scripts/analyze_email.py message.eml

# Only visible text is available (no headers)
python scripts/analyze_email.py --text pasted.txt

# Human-readable output instead of JSON
python scripts/analyze_email.py message.eml --format text
```

Input can also be piped on stdin with `-` as the path.

The JSON output contains:

| Field | Meaning |
|---|---|
| `score` | 0-100 risk score (sum of signal weights, capped at 100) |
| `verdict` | `likely phishing` (55+), `suspicious` (25-54), `no strong phishing signs` (<25) |
| `confidence` | `high` when authentication results were present, lower without headers |
| `signals` | Each warning sign with its weight, a plain explanation and evidence |

## Step 3: explain the result to the user

1. Lead with the verdict in one sentence.
2. List the 3-5 strongest signals in plain language, quoting the evidence
   (for example: "the link says paypal.com but actually goes to account-verify.xyz").
3. Add your own reading of the message. The analyzer is heuristic: a well-crafted
   phish from a compromised real account can score low, and a legitimate
   marketing email can pick up weak signals such as a Return-Path mismatch.
   Weigh the context the user gives (did they expect this email?).
4. Tell them what to do:
   - **Likely phishing / suspicious:** do not click links, open attachments or
     reply. Report it (Gmail: "Report phishing"; Outlook: "Report" > "Report phishing";
     India: report SMS/call fraud via Chakshu on sancharsaathi.gov.in, and money
     lost to fraud at cybercrime.gov.in or helpline 1930). If they already clicked or entered details, they should change
     that password from the official site or app, turn on two-factor
     authentication, and contact their bank immediately if payment details were shared.
   - **No strong signs:** still verify by opening the official app or typing the
     website address directly rather than using the email's links.

## Signals checked

- **Authentication:** SPF fail/softfail, DKIM fail, DMARC fail, no authentication.
- **Sender:** look-alike domains (paypa1, g00gle, linkedln), brand names inside
  unrelated domains, punycode, display name claiming a brand or showing a fake
  address, "bank/support/security" names on free mailboxes, Reply-To and
  Return-Path pointing elsewhere.
- **Links:** visible text showing one site but linking to another, brand names
  on non-brand domains, look-alike domains, raw IP addresses, `@` tricks,
  punycode, URL shorteners, risky TLDs, long subdomain chains, plain http.
- **Content:** urgency and threats, requests to log in or share passwords/OTP/KYC,
  money and prize lures, generic greetings, forms with password fields.
- **Attachments:** executables and scripts, double extensions (`invoice.pdf.html`),
  macro-enabled Office files, HTML/SVG files, archives and disk images.

## Limits

- Heuristic, not a guarantee. Always combine the score with judgement.
- The brand list covers common global and Indian brands; edit `BRANDS` in the
  script to add your organisation's domains.
- No reputation lookups (VirusTotal, URL blocklists) because the tool is offline by design.

## Examples

`examples/` contains a phishing email, a genuine notification and a pasted SMS-style
message to try:

```bash
python scripts/analyze_email.py examples/phishing_sample.eml --format text
python scripts/analyze_email.py examples/legit_sample.eml --format text
python scripts/analyze_email.py --text examples/pasted_text_sample.txt --format text
```

---
name: qr-check
description: Decodes QR codes from photos, screenshots, posters or emails and says where they really lead before anyone scans them. Use when the user shares a QR code image or asks if a QR code, UPI payment QR, parking or restaurant QR, or an email asking them to scan a code is safe. Flags look-alike links, app downloads, UPI "scan to receive money" scams, crypto, Wi-Fi and 2FA codes. Offline; never opens links.
---

# QR Check: see where a QR code goes before you scan it

QR codes hide their destination, which is why scammers paste fake ones on parking
meters, restaurant tables and posters, and send them in emails ("quishing").
QR Check decodes every code in an image or email and explains, in plain words,
what scanning it would do and whether that looks safe.

It runs offline: links are never opened.

## When to use

- The user shares a photo or screenshot of a QR code and asks if it is safe.
- An email says "scan this code to re-enable MFA / view the document / pay".
- Someone asks them to scan a UPI QR to "receive" money, a refund or a prize.
- Checking a folder of QR images (for example from a phishing training exercise).

## Setup

```bash
pip install opencv-python-headless numpy pillow
```

## Run it

```bash
# A photo, screenshot or poster
python scripts/qr_check.py photo.jpg --format text

# An email file with QR images attached or inline
python scripts/qr_check.py message.eml --format text

# Every image and .eml in a folder, riskiest first
python scripts/qr_check.py folder/ --format text

# Already have the decoded text (e.g. from the phone's camera preview)
python scripts/qr_check.py --text "upi://pay?pa=someone@okaxis&am=500" --format text
```

JSON output (default) gives, per code: `type`, `content`, `details`, a 0-100
`score`, a `verdict` (`dangerous` 50+, `be careful` 20-49, `looks safe` under
20) and the `signals` behind it.

If no code is found, ask for a sharper, closer, uncropped picture, or for the
text the phone's camera shows when it previews the code.

## What it understands

| Code type | What is checked |
|---|---|
| Web link | Look-alike brand names (paypa1, g00gle), official names used as a decoy at the front of another domain (`login.microsoftonline.com.evil.example`), brand names on unrelated domains, raw IP addresses, punycode, URL shorteners, risky endings, '@' tricks, login/verify/KYC pages, direct downloads of .apk/.exe and other programs, redirects |
| UPI payment | Payee UPI ID, name, amount and note; prefilled amounts; brand names that do not match the UPI ID; refund/prize/KYC/penalty wording; the rule that scanning always *pays*, never receives |
| Crypto | Wallet address and prefilled amount; payments cannot be reversed |
| 2FA (otpauth) | Warns that it is a login secret that should only be scanned on the account's own site |
| Wi-Fi | Network name and security; open networks |
| Phone, SMS, email | The number or address it will contact, prefilled messages |
| App links | App store links and iPhone apps installed outside the App Store |
| Plain text | Shown as-is, with any embedded link checked |

## How to report back

1. Lead with the verdict and what the code does in one sentence ("This QR code
   opens a UPI payment of ₹4,999 to refund.desk.demo@examplebank").
2. List the strongest warning signs with their evidence.
3. Give clear next steps:
   - **Dangerous / be careful:** do not scan it. For a public sticker (parking,
     restaurant, charging station), tell the business. For email, report it as
     phishing. For payments, pay only through the official app or website you
     open yourself.
   - **UPI:** remind them that receiving money never needs a QR scan or a PIN;
     always check the payee name the UPI app shows before entering the PIN.
     In India, payment fraud can be reported at cybercrime.gov.in or on 1930.
   - **Looks safe:** still check the address in the phone's preview before
     opening, and make sure the sticker is not pasted over another one.

## Limits

- Offline and rule-based: it does not look up live blocklists, and a short link's
  final destination cannot be seen without opening it.
- A "looks safe" result means no warning signs were found, not a guarantee.
- Very blurry, angled or partly covered codes may not decode.

## Examples

```bash
python scripts/qr_check.py examples --format text
```

| File | What it shows |
|---|---|
| `safe_menu_link.png` | an ordinary link |
| `phishing_link.png` | a PayPal look-alike login page |
| `poster_photo.jpg` | the same fake link as a small QR on a photo |
| `upi_refund_scam.png` | a "refund" UPI code that actually takes ₹4,999 |
| `upi_shop.png` | a normal shop UPI code |
| `free_wifi.png` | an open Wi-Fi network |
| `quishing_email.eml` | an "MFA reset" email with a QR attachment |

All example addresses use reserved `example` domains and made-up UPI IDs.

"""
Seed-corpus generator.

The original project trained on 48 hand-written emails, which is far too few for
a model to learn anything general. This module generates a *labelled synthetic*
bootstrap corpus from varied templates (every row is tagged source=synthetic),
so the project works out-of-the-box. For real-world accuracy, retrain on a
public corpus (see README: Nazario phishing corpus, Enron/SpamAssassin ham,
or the Kaggle "Phishing Email Detection" dataset):

    python -m phishhook train --csv your_dataset.csv --text-col body --label-col label

IMPORTANT: the user's original 48 emails are NEVER used for training by default;
they are kept as an independent hold-out test set.
"""
from __future__ import annotations

import csv
import random
from pathlib import Path

R = random.Random(1337)
pick = R.choice

BRANDS = [("PayPal", "paypal.com"), ("Amazon", "amazon.in"), ("Apple", "apple.com"), ("Microsoft", "microsoft.com"),
          ("Netflix", "netflix.com"), ("SBI", "sbi.co.in"), ("HDFC Bank", "hdfcbank.com"), ("ICICI Bank", "icicibank.com"),
          ("Google", "google.com"), ("DHL", "dhl.com"), ("FedEx", "fedex.com"), ("Instagram", "instagram.com"),
          ("LinkedIn", "linkedin.com"), ("Flipkart", "flipkart.com"), ("Paytm", "paytm.com"), ("IRCTC", "irctc.co.in"),
          ("Income Tax Department", "incometax.gov.in"), ("DocuSign", "docusign.net"), ("Coinbase", "coinbase.com")]
BAD_TLDS = ["xyz", "top", "click", "support", "online", "site", "info", "live", "icu", "shop"]
NAMES = ["Priya", "Rahul", "Ananya", "Arjun", "Kavya", "Vikram", "Sneha", "Karthik", "Divya", "Rohan", "Meera", "Aditya",
         "Lakshmi", "Suresh", "Neha", "Sam", "Emily", "David", "Fatima", "Chen"]
ORGS = ["company.com", "hindustanuniv.ac.in", "techcorp.in", "infosys.com", "college.edu", "startup.io", "agency.co.in"]


def _bad_domain(brand_dom: str) -> str:
    label = brand_dom.split(".")[0]
    variants = [
        f"{label}-secure-login.{pick(BAD_TLDS)}", f"{label}.account-verify.{pick(BAD_TLDS)}",
        label.replace("a", "4", 1) + ".com", label.replace("l", "1", 1) + ".com", label.replace("o", "0", 1) + "-support.com",
        f"secure-{label}-update.com", f"{label}{pick(['-help', '-service', 'support', '-alerts'])}.{pick(BAD_TLDS)}",
        f"{R.randint(100, 223)}.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(1, 254)}",
        f"{pick(['bit.ly', 'tinyurl.com', 'cutt.ly', 'rb.gy'])}/{''.join(R.choices('abcdefghjkmnpqrstuvwxyz23456789', k=7))}",
    ]
    return pick(variants)


def _phish() -> dict:
    brand, dom = pick(BRANDS)
    bad = _bad_domain(dom)
    url = f"http{'s' if R.random() < .5 else ''}://{bad}/{pick(['login', 'verify', 'account/update', 'secure/signin', 'confirm', 'kyc', 'refund/claim', 'track'])}"
    hours = pick(["24 hours", "12 hours", "48 hours", "2 hours", "today"])
    greet = pick(["Dear Customer,", "Dear User,", "Dear valued member,", "Hello,", "Dear Account Holder,", ""])
    sender = pick([f"security@{bad.split('/')[0]}", f"no-reply@{dom.split('.')[0]}-alerts.{pick(BAD_TLDS)}",
                   f"{dom.split('.')[0]}.support{R.randint(1, 99)}@gmail.com", f"service@{bad.split('/')[0]}"])
    kind = R.randrange(11)
    if kind == 0:
        s, b = (f"{brand} account suspended", f"{greet} We detected unusual sign-in activity on your {brand} account. "
                f"Your account has been temporarily suspended. Verify your identity within {hours} at {url} or it will be permanently closed.")
    elif kind == 1:
        s, b = (pick(["Delivery attempt failed", "Your parcel is on hold", "Shipment notification"]),
                f"{greet} We were unable to deliver your package (tracking #{R.randint(10**9, 10**10)}). A redelivery fee of Rs {R.randint(25, 99)} "
                f"is pending. Update your address and pay now: {url}")
    elif kind == 2:
        s, b = (pick(["Invoice overdue", f"Payment failed - {brand}", "Unpaid invoice #" + str(R.randint(1000, 99999))]),
                f"{greet} Your payment could not be processed and your subscription will be cancelled. "
                f"Update your billing details immediately to avoid penalties: {url}")
    elif kind == 3:
        s, b = (pick(["Congratulations! You have won", "Claim your reward", "You are our lucky winner"]),
                f"{greet} You have won a {pick(['iPhone 16', 'Rs 50,000 gift card', 'cash prize of $1000', 'free laptop'])} in our "
                f"{brand} anniversary draw! Claim your prize within {hours} by entering your card details here: {url}")
    elif kind == 4:
        n = pick(NAMES)
        s, b = (pick(["Quick favour", "Are you available?", "Urgent request", "Confidential"]),
                f"Hi, are you at your desk? I need you to purchase {R.randint(3, 10)} {pick(['Google Play', 'Amazon', 'Apple'])} gift cards "
                f"for a client today. Keep this confidential and don't tell anyone, I'm in a meeting. Send me the codes asap. - {n}, CEO")
        sender = f"{n.lower()}.ceo{R.randint(1, 99)}@{pick(['gmail.com', 'outlook.com', 'yahoo.com'])}"
    elif kind == 5:
        s, b = (pick(["Income tax refund approved", "Tax refund pending", "GST refund notification"]),
                f"{greet} You are eligible for a tax refund of Rs {R.randint(5, 90)},{R.randint(100, 999)}. To receive it, "
                f"verify your PAN, Aadhaar and bank account details at {url} within {hours}.")
    elif kind == 6:
        s, b = (pick(["Your password expires today", "Mailbox storage full", "IT Helpdesk: action required"]),
                f"{greet} Your email password will expire today. To keep using your mailbox, re-enter your login credentials here: "
                f"{url}. Failure to do so will result in your account being disabled.")
    elif kind == 7:
        s, b = (pick(["Scan to verify your account", "Multi-factor authentication update", "Security update required"]),
                f"{greet} Your {brand} multi-factor authentication must be re-enabled. Scan the QR code below with your phone "
                f"to verify your login within {hours}, otherwise access will be restricted.")
    elif kind == 8:
        s, b = (pick(["Work from home job offer", "Part-time job - earn Rs 5000 daily", "Selected for remote position"]),
                f"{greet} You have been selected for a part-time job. Earn Rs {R.randint(3, 9)},000 per day by liking videos. "
                f"Pay a refundable registration fee of Rs {R.randint(1, 5)}99 to start. Click here: {url}")
    elif kind == 9:
        s, b = (pick(["KYC update pending", "Your KYC has expired", "Complete KYC or account will be blocked"]),
                f"{greet} Your {brand} KYC is pending. Your account will be blocked today. Share the OTP sent to your phone and "
                f"update your KYC at {url}.")
    else:
        s, b = (pick(["Wallet verification required", "Unauthorized withdrawal detected"]),
                f"{greet} An unauthorized withdrawal of {R.randint(1, 4)}.{R.randint(10, 99)} BTC was attempted from your {brand} wallet. "
                f"To cancel it, confirm your recovery phrase at {url} immediately.")
    if R.random() < .3:
        s = pick(["URGENT: ", "Action required: ", "⚠️ ", "Final notice: ", "[Alert] "]) + s
    return {"subject": s, "from": sender, "body": b, "label": "phishing", "source": "synthetic"}


def _legit() -> dict:
    brand, dom = pick(BRANDS)
    n1, n2 = pick(NAMES), pick(NAMES)
    org = pick(ORGS)
    kind = R.randrange(14)
    if kind == 0:
        s, b, f = ("Meeting notes", f"Hi {n2}, attaching the notes from today's sync. Action items are in section 2. Let me know if I missed anything. Thanks, {n1}", f"{n1.lower()}@{org}")
    elif kind == 1:
        s, b, f = (f"Your {brand} order has shipped", f"Hi {n2}, your order #{R.randint(10**6, 10**7)} has shipped and should arrive by {pick(['Monday', 'Thursday', 'the 14th'])}. "
                   f"You can track it any time from Your Orders in the {brand} app.", f"shipment-tracking@{dom}")
    elif kind == 2:
        s, b, f = ("Assignment deadline extended", f"Dear students, the deadline for assignment {R.randint(1, 6)} has been extended to Friday. Submit through the LMS as usual. Regards, Dr. {n1}", f"{n1.lower()}@hindustanuniv.ac.in")
    elif kind == 3:
        s, b, f = (f"Your {brand} statement is ready", f"Hello {n2}, your monthly statement for {pick(['October', 'November', 'December'])} is now available. "
                   f"Sign in through the official app or website you normally use to view it. We will never ask for your password or OTP by email.", f"statements@{dom}")
    elif kind == 4:
        s, b, f = ("Lunch tomorrow?", f"Hey {n2}! Want to grab lunch tomorrow near the office? The new dosa place got good reviews. - {n1}", f"{n1.lower()}@gmail.com")
    elif kind == 5:
        s, b, f = ("New sign-in to your account", f"Hi {n2}, we noticed a new sign-in to your {brand} account from Chrome on Windows in Chennai. "
                   f"If this was you, you don't need to do anything. If not, review your security settings from the {brand} app.", f"no-reply@{dom}")
    elif kind == 6:
        s, b, f = ("Pull request review requested", f"{n1} requested your review on pull request #{R.randint(10, 999)}: 'Fix pagination bug in reports module'.", "notifications@github.com")
    elif kind == 7:
        s, b, f = ("Workshop registration confirmed", f"Hi {n2}, you are registered for the {pick(['cloud security', 'machine learning', 'ethical hacking', 'IoT'])} workshop on Saturday at 10 am in Seminar Hall B. Bring your laptop.", f"events@{org}")
    elif kind == 8:
        s, b, f = ("Your receipt", f"Thanks for your payment of Rs {R.randint(99, 4999)} to {brand}. Transaction ID {R.randint(10**8, 10**9)}. Keep this email for your records.", f"receipts@{dom}")
    elif kind == 9:
        s, b, f = ("Re: project report", f"Thanks {n1}, I went through the draft. The methodology section looks good; could you add the confusion matrix to results? We can discuss on Thursday.", f"{n2.lower()}@{org}")
    elif kind == 10:
        s, b, f = ("Family dinner on Sunday", f"Hi kanna, everyone is coming home on Sunday for dinner. Please come by 7. Amma", f"{n1.lower()}{R.randint(50, 99)}@yahoo.com")
    elif kind == 11:
        s, b, f = ("Interview schedule", f"Dear {n2}, thank you for applying. Your technical interview is scheduled for {pick(['Monday', 'Wednesday'])} at 11:00 IST on Microsoft Teams. The calendar invite has been sent. Regards, Talent team", f"careers@{org}")
    elif kind == 12:
        s, b, f = ("Newsletter: this week in security", f"This week: new ML-KEM adoption in browsers, a recap of the {pick(['OWASP', 'DEF CON', 'Black Hat'])} talks, and tips on writing better threat models.", f"newsletter@{org}")
    else:
        s, b, f = ("Your password was changed", f"Hi {n2}, the password for your {brand} account was changed successfully. If you made this change, no action is needed.", f"account-security@{dom}")
    return {"subject": s, "from": f, "body": b, "label": "legit", "source": "synthetic"}


def generate(n: int = 1600) -> list[dict]:
    rows = [_phish() if i % 2 == 0 else _legit() for i in range(n)]
    R.shuffle(rows)
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["subject", "from", "body", "label", "source"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    out = Path(__file__).parent / "data" / "synthetic_seed.csv"
    write_csv(generate(), out)
    print("wrote", out)

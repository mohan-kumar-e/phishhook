# PhisHook

Offline phishing email checker for AI agents.

Give it an email (raw source or pasted text) and it returns a 0-100 risk score
plus the exact warning signs: failed SPF/DKIM/DMARC, look-alike sender domains,
links whose text and destination don't match, urgency and credential requests,
and dangerous attachments.

- No login, no API keys, no network calls. It never opens links.
- Pure Python standard library (3.8+), nothing to install.
- Covers common global and Indian brands (PayPal, Microsoft, Amazon, SBI, HDFC, ICICI, Paytm and more).

## Quick start

```bash
python scripts/analyze_email.py examples/phishing_sample.eml --format text
```

```
PhisHook verdict: LIKELY PHISHING  (score 100/100, confidence: high)
Signals:
  [+30] DMARC failed: the sender domain did not authorise this message.
  [+30] Sender domain imitates PayPal by spelling.
  [+25] Visible link text shows one site but the link goes to another.
  ...
```

See `SKILL.md` for full usage and how the agent should explain results.

## Files

```
SKILL.md                     instructions for the agent
scripts/analyze_email.py     the analyzer
examples/                    sample phishing, genuine and pasted-text messages
```

## License

MIT

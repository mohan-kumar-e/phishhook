# QR Check

See where a QR code really leads before you scan it. Packaged as an agent skill.

Give it a photo, screenshot, poster or email and it decodes every QR code and
explains what scanning it would do: open a look-alike login page, download an
app, pay someone over UPI, send crypto, join a Wi-Fi network or add a 2FA secret.
Each code gets a 0-100 risk score and the reasons behind it.

- Offline: links are never opened.
- Understands UPI payment codes, including the "scan to receive money" scam.
- Reads codes from photos of posters, small codes in screenshots and QR images
  attached to emails.
- Needs `opencv-python-headless`, `numpy` and `Pillow`.

## Quick start

```bash
pip install opencv-python-headless numpy pillow
python scripts/qr_check.py examples --format text
```

```
QR Check: upi_refund_scam.png  ->  DANGEROUS
  Code 1: UPI payment  (risk 70/100, dangerous)
    payee_name: Amazon Refund Team
    amount: 4999
    [+25] Payee name or note mentions Amazon but the UPI ID does not.
...
```

The QR decoding approach comes from the quishing detector in PhisHook.
See `SKILL.md` for options and how the agent should explain results.

## License

MIT

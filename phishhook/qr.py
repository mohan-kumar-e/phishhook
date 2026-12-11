"""
QR-code ("quishing") extraction.

Quishing puts the phishing link inside a QR-code IMAGE: text filters and URL
scanners see no link at all, and the victim opens it on a phone, outside the
corporate proxy. PhisHook decodes every QR code found in image attachments,
inline (cid:) images and data: URIs, then runs the decoded URLs through the
normal URL analyser.

Uses OpenCV's built-in QR detector (pip install opencv-python-headless).
If OpenCV is missing, QR decoding is skipped and the report says so.
"""
from __future__ import annotations

MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_SIDE = 2000


def available() -> bool:
    try:
        import cv2  # noqa: F401
        return True
    except ImportError:
        return False


def decode_qr(data: bytes) -> list[str]:
    """Return every QR payload found in an image (PNG/JPEG/GIF/BMP/WebP bytes)."""
    if not data or len(data) > MAX_IMAGE_BYTES:
        return []
    try:
        import cv2
        import numpy as np
    except ImportError:
        return []
    img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
    if img is None:                       # e.g. GIF: fall back to Pillow
        try:
            import io

            from PIL import Image
            img = cv2.cvtColor(np.array(Image.open(io.BytesIO(data)).convert("RGB")), cv2.COLOR_RGB2BGR)
        except Exception:
            return []
    h, w = img.shape[:2]
    if max(h, w) > MAX_SIDE:
        s = MAX_SIDE / max(h, w)
        img = cv2.resize(img, (int(w * s), int(h * s)), interpolation=cv2.INTER_AREA)
    det = cv2.QRCodeDetector()
    found: list[str] = []
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    # try: as-is, binarised, upscaled (small QR codes in email signatures)
    variants = [img, cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]]
    if max(h, w) < 400:
        variants.append(cv2.resize(gray, None, fx=3, fy=3, interpolation=cv2.INTER_NEAREST))
    for v in variants:
        try:
            ok, texts, _, _ = det.detectAndDecodeMulti(v)
        except cv2.error:
            ok, texts = False, ()
        if ok:
            found += [t for t in texts if t]
        if found:
            break
        try:
            t, _, _ = det.detectAndDecode(v)
            if t:
                found.append(t)
                break
        except cv2.error:
            pass
    return list(dict.fromkeys(found))

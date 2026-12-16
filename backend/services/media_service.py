"""Server-side multimodal media inspection (QR Quishing decoding via OpenCV)."""

from __future__ import annotations

import cv2
import numpy as np


def decode_qr_from_bytes(image_bytes: bytes) -> tuple[str | None, str]:
    """Decode QR payload from raw image bytes using OpenCV QRCodeDetector.

    Returns (decoded_text_or_none, decoder_detail).
    """
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None, "invalid_image"

    detector = cv2.QRCodeDetector()

    # Pass 1: Direct BGR decode
    data, _, _ = detector.detectAndDecode(img)
    if data:
        return data.strip(), "opencv_qr_direct"

    # Pass 2: Grayscale + Otsu thresholding for low-contrast stickers/photos
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    data, _, _ = detector.detectAndDecode(gray)
    if data:
        return data.strip(), "opencv_qr_gray"

    _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    data, _, _ = detector.detectAndDecode(thresh)
    if data:
        return data.strip(), "opencv_qr_otsu"

    return None, "opencv_no_qr"

"""OCR and conservative document-screening helpers for DocuShield."""

from __future__ import annotations

import os
import re
import shutil
from io import BytesIO
from pathlib import Path
from typing import Any

from tampering_model import model_status, screen_document

try:
    import pymupdf as fitz
    import pytesseract
    from PIL import Image, ImageChops, ImageOps, ImageStat
    import numpy as np
    import cv2
except ImportError:  # Keep the Flask UI usable when optional OCR packages are absent.
    fitz = None
    pytesseract = None
    Image = None
    ImageChops = None
    ImageOps = None
    ImageStat = None
    np = None
    cv2 = None

# Tesseract is commonly installed outside PATH on Windows.
_tesseract_candidates = [
    os.environ.get("TESSERACT_CMD", ""),
    r"C:\Program Files\Tesseract-OCR\tesseract.exe",
    r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
]
if pytesseract:
    for candidate in _tesseract_candidates:
        if candidate and Path(candidate).is_file():
            pytesseract.pytesseract.tesseract_cmd = candidate
            break

if pytesseract and os.environ.get("TESSERACT_CMD"):
    pytesseract.pytesseract.tesseract_cmd = os.environ["TESSERACT_CMD"]

MAX_PAGES = 25
MAX_OCR_CHARS = 100_000
DATE_RE = re.compile(
    r"\b(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|"
    r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
    r"\s+\d{1,2},?\s+\d{4})\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d ()-]{7,}\d)(?!\w)")
ID_RE = re.compile(
    r"\b(?:id|roll|registration|reference|account|certificate|student)\s*"
    r"(?:no|number|#)?\s*[:.-]?\s*([A-Z0-9/-]{5,})\b",
    re.IGNORECASE,
)
NAME_RE = re.compile(
    r"\b(?:student\s+name|candidate\s+name|full\s+name|name)\s*[:.-]\s*"
    r"([A-Z][A-Z .'-]{2,60})",
    re.IGNORECASE,
)


def capabilities() -> dict[str, Any]:
    """Return installed OCR/model capability without loading executable model files."""
    if not pytesseract or not Image or not fitz:
        return {
            "ocr_available": False,
            "ocr_reason": "Install the Python dependencies from requirements.txt.",
            "tampering_model": model_status(),
        }

    if not shutil.which(pytesseract.pytesseract.tesseract_cmd):
        command = pytesseract.pytesseract.tesseract_cmd
        if not Path(command).is_file():
            return {
                "ocr_available": False,
                "ocr_reason": "Install the Tesseract OCR application and add it to PATH.",
                "tampering_model": model_status(),
            }

    try:
        version = str(pytesseract.get_tesseract_version())
    except Exception:
        return {
            "ocr_available": False,
            "ocr_reason": "Tesseract could not start. Check its installation and language data.",
            "tampering_model": model_status(),
        }

    return {
        "ocr_available": True,
        "ocr_reason": None,
        "ocr_version": version,
        "tampering_model": model_status(),
    }


def _extract_fields(text: str, qr_codes: list[str] | None = None) -> dict[str, list[str]]:
    def unique(values: list[str]) -> list[str]:
        return sorted({" ".join(value.strip().split()) for value in values if value.strip()})

    return {
        "names": unique(NAME_RE.findall(text)),
        "dates": unique(DATE_RE.findall(text)),
        "emails": unique(EMAIL_RE.findall(text)),
        "phone_numbers": unique(PHONE_RE.findall(text)),
        "identifiers": unique(ID_RE.findall(text)),
        "qr_codes": unique(qr_codes or []),
    }


def compare_extracted_fields(documents: list[dict[str, Any]]) -> list[str]:
    """Flag clearly different OCR values as review prompts, never as fraud findings."""
    warnings: list[str] = []
    for field in ("names", "emails", "phone_numbers", "identifiers", "qr_codes"):
        populated = [set(doc["fields"].get(field, [])) for doc in documents]
        populated = [values for values in populated if values]
        if len(populated) > 1 and not set.intersection(*populated):
            label = field.replace("_", " ")
            warnings.append(
                f"The extracted {label} differ across the uploaded files. "
                "Confirm that these documents are expected to belong together."
            )
    return warnings


def validate_document(file_path: str | Path, extension: str) -> str | None:
    """Decode the full input before keeping it as a report attachment."""
    try:
        if extension.lower() == ".pdf":
            with fitz.open(file_path) as document:
                if document.is_encrypted:
                    return "Password-protected PDFs are not supported."
                if document.page_count < 1:
                    return "The PDF does not contain any pages."
                if document.page_count > MAX_PAGES:
                    return f"PDFs are limited to {MAX_PAGES} pages per file."
        else:
            with Image.open(file_path) as image:
                image.verify()
            with Image.open(file_path) as image:
                if image.width * image.height > 40_000_000:
                    return "Image dimensions exceed the supported 40 megapixel limit."
    except Exception:
        return "The file is not a valid, readable PDF or image."
    return None


def _ocr_image(image: Any) -> str:
    normalized = ImageOps.exif_transpose(image).convert("RGB")
    normalized.thumbnail((3000, 3000))
    return pytesseract.image_to_string(normalized, timeout=20)


def _visual_signal(image: Any) -> dict[str, Any]:
    """Return a descriptive recompression metric; it is not a tampering verdict."""
    normalized = ImageOps.exif_transpose(image).convert("RGB")
    normalized.thumbnail((1800, 1800))
    buffer = BytesIO()
    normalized.save(buffer, format="JPEG", quality=90)
    buffer.seek(0)
    recompressed = Image.open(buffer).convert("RGB")
    difference = ImageChops.difference(normalized, recompressed)
    mean_deviation = round(sum(ImageStat.Stat(difference).mean) / 3, 2)
    return {
        "metric": "JPEG recompression mean difference",
        "value": mean_deviation,
        "note": "A screening metric only; recompression differences cannot establish document tampering.",
    }


def _preprocess_image(image: Any) -> Any:
    """Apply preprocessing to the image for better OCR results."""
    # Convert the image to grayscale
    gray = cv2.cvtColor(np.array(image), cv2.COLOR_BGR2GRAY)
    # Apply Gaussian blur to the image
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    # Perform edge detection
    edged = cv2.Canny(blurred, 50, 150)
    # Dilate the edges
    dilated = cv2.dilate(edged, None, iterations=2)
    # Erode the image to remove noise
    eroded = cv2.erode(dilated, None, iterations=1)
    return Image.fromarray(eroded)


def _decode_qr_codes(image: Any) -> list[str]:
    """Decode QR codes from an image, if OpenCV is available."""
    if not cv2:
        return []
    try:
        rgb = np.asarray(ImageOps.exif_transpose(image).convert("RGB"))
        gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
        detector = cv2.QRCodeDetector()
        values: list[str] = []
        detected, decoded, _points = detector.detectAndDecodeMulti(gray)
        if detected:
            for value in decoded:
                cleaned = str(value).strip()
                if cleaned:
                    values.append(cleaned)
        if not values:
            value, _points, _straight = detector.detectAndDecode(gray)
            if str(value).strip():
                values.append(str(value).strip())
        return sorted(set(values))
    except Exception:
        return []


def _prepare_ocr_image(image: Any) -> Any:
    """Normalize an image before sending it to Tesseract."""
    normalized = ImageOps.exif_transpose(image).convert("RGB")
    normalized.thumbnail((3000, 3000))
    gray = ImageOps.grayscale(normalized)
    gray = ImageOps.autocontrast(gray)
    return gray


def analyze_document(
    file_path: str | Path,
    extension: str,
    include_visual_checks: bool = True,
) -> dict[str, Any]:
    """Extract text and conservative metadata from an already-validated file."""
    if not Image or not fitz:
        return {
            "ocr_available": False,
            "extraction_available": False,
            "extraction_method": "Unavailable",
            "ocr_error": "Python OCR dependencies are not installed.",
            "text": "",
            "fields": _extract_fields(""),
            "page_count": 0,
            "visual_signal": None,
            "tampering_signal": {"available": False, "reason": "Image processing is unavailable."},
        }

    path = Path(file_path)
    extension = extension.lower()
    text_parts: list[str] = []
    qr_codes: list[str] = []
    methods: set[str] = set()
    visual_signal = None
    tampering_signal = {"available": False, "reason": "Experimental screening is disabled."}
    page_count = 0
    tesseract_available = bool(pytesseract and capabilities()["ocr_available"])
    try:
        if include_visual_checks:
            tampering_signal = screen_document(path, extension)
        if extension == ".pdf":
            with fitz.open(path) as document:
                if document.is_encrypted:
                    raise ValueError("Password-protected PDFs are not supported.")
                page_count = min(document.page_count, MAX_PAGES)
                for page in document[:MAX_PAGES]:
                    pixmap = page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5), alpha=False)
                    with Image.open(BytesIO(pixmap.tobytes("png"))) as page_image:
                        qr_codes.extend(_decode_qr_codes(page_image))
                    native_text = page.get_text("text").strip()
                    if native_text:
                        text_parts.append(native_text)
                        methods.add("PDF text layer")
                    elif tesseract_available:
                        pixmap = page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5), alpha=False)
                        with Image.open(BytesIO(pixmap.tobytes("png"))) as image:
                            qr_codes.extend(_decode_qr_codes(image))
                            text_parts.append(_ocr_image(_prepare_ocr_image(image)))
                        methods.add("Tesseract OCR")
                    else:
                        pixmap = page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5), alpha=False)
                        with Image.open(BytesIO(pixmap.tobytes("png"))) as image:
                            qr_codes.extend(_decode_qr_codes(image))
        else:
            with Image.open(path) as image:
                image.verify()
            with Image.open(path) as image:
                page_count = 1
                if include_visual_checks:
                    visual_signal = _visual_signal(image)
                if not tesseract_available:
                    qr_codes.extend(_decode_qr_codes(image))
                    raise RuntimeError("Install the Tesseract OCR application and add it to PATH.")
                qr_codes.extend(_decode_qr_codes(image))
                text_parts.append(_ocr_image(_prepare_ocr_image(image)))
                methods.add("Tesseract OCR")
        text = "\n".join(text_parts)[:MAX_OCR_CHARS]
        extraction_method = " + ".join(sorted(methods)) if methods else "Unavailable"
        extraction_available = bool(text.strip())
        ocr_error = None
        if not extraction_available:
            ocr_error = (
                "Tesseract OCR is not installed and this PDF has no selectable text."
                if extension == ".pdf"
                else "Tesseract OCR is not available for this image."
            )
        return {
            "ocr_available": "Tesseract OCR" in methods,
            "extraction_available": extraction_available,
            "extraction_method": extraction_method,
            "ocr_error": ocr_error,
            "text": text,
            "fields": _extract_fields(text, qr_codes),
            "page_count": page_count,
            "visual_signal": visual_signal,
            "tampering_signal": tampering_signal,
        }
    except ValueError as error:
        return {
            "ocr_available": False,
            "extraction_available": False,
            "extraction_method": "Unavailable",
            "ocr_error": str(error),
            "text": "",
            "fields": _extract_fields(""),
            "page_count": page_count,
            "visual_signal": visual_signal,
            "tampering_signal": tampering_signal,
        }
    except Exception as error:
        error_name = type(error).__name__
        if "Tesseract OCR" in str(error):
            message = str(error)
        elif "TesseractNotFound" in error_name or "TesseractError" in error_name:
            message = "Tesseract OCR could not process this document. Check Tesseract and language data."
        elif "timeout" in str(error).lower():
            message = "OCR timed out while processing this document."
        else:
            message = "This file could not be decoded for OCR."
        return {
            "ocr_available": False,
            "extraction_available": False,
            "extraction_method": "Unavailable",
            "ocr_error": message,
            "text": "",
            "fields": _extract_fields(""),
            "page_count": page_count,
            "visual_signal": visual_signal,
            "tampering_signal": tampering_signal,
        }
"""Safe JSON-backed image screening model for experimental review signals."""

from __future__ import annotations

import json
from io import BytesIO
import math
from pathlib import Path
from statistics import fmean, pstdev
from typing import Any

try:
    import pymupdf
    from PIL import Image, ImageChops, ImageFilter, ImageOps, ImageStat
except ImportError:
    pymupdf = None
    Image = None
    ImageChops = None
    ImageFilter = None
    ImageOps = None
    ImageStat = None

MODEL_PATH = Path(__file__).resolve().parent / "models" / "tampering_model.json"
PATCH_SIZE = 32
IMAGE_SIZE = (256, 320)
FEATURE_VERSION = 2


def _pixel_values(image: Any) -> list[int]:
    flattened = getattr(image, "get_flattened_data", None)
    return list(flattened() if flattened else image.getdata())


def model_status() -> dict[str, Any]:
    if not MODEL_PATH.is_file():
        return {"available": False, "name": None, "scope": None}
    try:
        model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
        if model.get("feature_version") != FEATURE_VERSION:
            return {"available": False, "name": None, "scope": "Model feature version is unsupported."}
        return {
            "available": True,
            "name": model.get("name", "Experimental tampering screen"),
            "scope": model.get("training_scope", "unknown"),
            "metrics": model.get("validation_metrics", {}),
        }
    except (OSError, ValueError, TypeError):
        return {"available": False, "name": None, "scope": "Model file is invalid."}


def extract_patch_features(image: Any) -> list[list[float]]:
    """Describe local intensity, edge and recompression residual patterns."""
    if not Image:
        raise RuntimeError("Pillow is required for model inference.")
    normalized = ImageOps.exif_transpose(image).convert("L")
    normalized = ImageOps.fit(normalized, IMAGE_SIZE, method=Image.Resampling.LANCZOS)
    features: list[list[float]] = []
    for top in range(0, IMAGE_SIZE[1], PATCH_SIZE):
        for left in range(0, IMAGE_SIZE[0], PATCH_SIZE):
            patch = normalized.crop((left, top, left + PATCH_SIZE, top + PATCH_SIZE))
            pixels = _pixel_values(patch)
            mean_value = fmean(pixels)
            deviation = pstdev(pixels)
            histogram = patch.histogram()
            dark_fraction = sum(histogram[:160]) / len(pixels)
            bright_fraction = sum(histogram[246:]) / len(pixels)

            horizontal_edges = [
                abs(pixels[row * PATCH_SIZE + column] - pixels[row * PATCH_SIZE + column - 1])
                for row in range(PATCH_SIZE)
                for column in range(1, PATCH_SIZE)
            ]
            vertical_edges = [
                abs(pixels[row * PATCH_SIZE + column] - pixels[(row - 1) * PATCH_SIZE + column])
                for row in range(1, PATCH_SIZE)
                for column in range(PATCH_SIZE)
            ]
            blurred = patch.filter(ImageFilter.GaussianBlur(radius=1.2))
            residuals = [
                abs(original - smooth)
                for original, smooth in zip(pixels, _pixel_values(blurred))
            ]
            residual_mean = fmean(residuals)
            residual_deviation = pstdev(residuals)
            center = patch.crop((8, 8, 24, 24))
            edge_pixels = (
                _pixel_values(patch.crop((0, 0, PATCH_SIZE, 4)))
                + _pixel_values(patch.crop((0, PATCH_SIZE - 4, PATCH_SIZE, PATCH_SIZE)))
                + _pixel_values(patch.crop((0, 4, 4, PATCH_SIZE - 4)))
                + _pixel_values(patch.crop((PATCH_SIZE - 4, 4, PATCH_SIZE, PATCH_SIZE - 4)))
            )
            edge_mean = fmean(edge_pixels)
            row_means = [fmean(pixels[row * PATCH_SIZE : (row + 1) * PATCH_SIZE]) for row in range(PATCH_SIZE)]
            column_means = [
                fmean(pixels[row * PATCH_SIZE + column] for row in range(PATCH_SIZE))
                for column in range(PATCH_SIZE)
            ]
            row_jumps = [abs(right - left) for left, right in zip(row_means, row_means[1:])]
            column_jumps = [abs(right - left) for left, right in zip(column_means, column_means[1:])]
            strong_edge_fraction = sum(value > 32 for value in horizontal_edges + vertical_edges) / (
                len(horizontal_edges) + len(vertical_edges)
            )
            features.append(
                [
                    mean_value / 255,
                    deviation / 128,
                    dark_fraction,
                    bright_fraction,
                    fmean(horizontal_edges) / 255,
                    fmean(vertical_edges) / 255,
                    residual_mean / 64,
                    residual_deviation / 64,
                    (ImageStat.Stat(center).mean[0] - edge_mean) / 255,
                    fmean(row_jumps) / 255,
                    fmean(column_jumps) / 255,
                    max(row_jumps, default=0) / 255,
                    max(column_jumps, default=0) / 255,
                    strong_edge_fraction,
                ]
            )
    return features


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-min(value, 60)))
    exp_value = math.exp(max(value, -60))
    return exp_value / (1.0 + exp_value)


def _predict_probabilities(features: list[list[float]], model: dict[str, Any]) -> list[float]:
    means = model["feature_means"]
    scales = model["feature_scales"]
    weights = model["weights"]
    intercept = model["intercept"]
    probabilities = []
    for row in features:
        score = intercept + sum(
            weight * ((value - mean) / scale)
            for value, mean, scale, weight in zip(row, means, scales, weights)
        )
        probabilities.append(_sigmoid(score))
    return probabilities


def screen_image(image: Any) -> dict[str, Any]:
    """Return a synthetic-data review signal, never an authenticity verdict."""
    try:
        model = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {"available": False, "reason": "Tampering model is not trained or configured."}
    if model.get("feature_version") != FEATURE_VERSION:
        return {"available": False, "reason": "Tampering model feature version is unsupported."}
    try:
        probabilities = _predict_probabilities(extract_patch_features(image), model)
    except Exception:
        return {"available": False, "reason": "Tampering model could not process this image."}
    score = max(probabilities, default=0.0)
    threshold = float(model.get("threshold", 0.8))
    return {
        "available": True,
        "experimental": True,
        "model_name": model.get("name", "Experimental tampering screen"),
        "training_scope": model.get("training_scope", "unknown"),
        "risk_score": round(score, 4),
        "threshold": round(threshold, 4),
        "review_recommended": score >= threshold,
        "note": "Experimental synthetic-data signal only. It cannot determine authenticity or prove tampering.",
    }


def screen_document(file_path: str | Path, extension: str) -> dict[str, Any]:
    """Screen every supported page and keep only the highest experimental signal."""
    if not model_status()["available"]:
        return {"available": False, "reason": "Tampering model is not trained or configured."}
    path = Path(file_path)
    results: list[dict[str, Any]] = []
    try:
        if extension.lower() == ".pdf":
            with pymupdf.open(path) as document:
                for page in document[:25]:
                    pixmap = page.get_pixmap(matrix=pymupdf.Matrix(1, 1), alpha=False)
                    with Image.open(BytesIO(pixmap.tobytes("png"))) as image:
                        results.append(screen_image(image))
        else:
            with Image.open(path) as image:
                results.append(screen_image(image))
    except Exception:
        return {"available": False, "reason": "Tampering model could not process this document."}
    available = [result for result in results if result.get("available")]
    if not available:
        return results[0] if results else {"available": False, "reason": "Document has no pages."}
    strongest = max(available, key=lambda result: result["risk_score"])
    strongest["pages_screened"] = len(available)
    return strongest
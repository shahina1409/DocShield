"""Train a clearly labelled synthetic-data tampering-screen prototype."""

from __future__ import annotations

import argparse
import json
import math
import random
from pathlib import Path
from statistics import fmean, pstdev
from typing import Any

from PIL import Image, ImageDraw, ImageFont

from tampering_model import (
    FEATURE_VERSION,
    IMAGE_SIZE,
    MODEL_PATH,
    PATCH_SIZE,
    extract_patch_features,
)


def synthetic_document(seed: int, tampered: bool) -> tuple[Image.Image, tuple[int, int, int, int] | None]:
    randomizer = random.Random(seed)
    width, height = IMAGE_SIZE
    paper = Image.new(
        "L",
        IMAGE_SIZE,
        randomizer.randint(235, 252),
    )
    draw = ImageDraw.Draw(paper)
    font = ImageFont.load_default()
    draw.rectangle((8, 8, width - 9, height - 9), outline=randomizer.randint(170, 210), width=1)
    draw.text((18, 18), randomizer.choice(["ACADEMIC RECORD", "PAYMENT RECEIPT", "OFFICIAL COPY"]), fill=35, font=font)
    draw.line((18, 34, width - 18, 34), fill=140, width=1)
    for row in range(44, height - 20, 19):
        line_width = randomizer.randint(58, width - 34)
        text = randomizer.choice(
            [
                "Name: Asha Verma",
                "Reference No: DS12345",
                "Date: 12/08/2025",
                "Amount: 1250.00",
                "Institution: Sample Office",
                "Account: 45678901",
            ]
        )
        draw.text((18, row), text[: max(8, line_width // 5)], fill=randomizer.randint(35, 105), font=font)
        if row % 3 == 0:
            draw.line((18, row + 12, 18 + line_width, row + 12), fill=randomizer.randint(205, 230), width=1)
    if randomizer.random() < 0.65:
        left, top = randomizer.randint(150, 196), randomizer.randint(245, 270)
        draw.ellipse((left, top, left + 35, top + 35), outline=randomizer.randint(80, 150), width=2)

    altered_box = None
    if tampered:
        box_width = randomizer.randint(58, 100)
        box_height = randomizer.randint(20, 34)
        left = randomizer.randint(25, width - box_width - 12)
        top = randomizer.randint(48, height - box_height - 18)
        altered_box = (left, top, left + box_width, top + box_height)
        draw.rectangle(altered_box, fill=randomizer.randint(248, 255), outline=randomizer.randint(35, 95), width=2)
        draw.text(
            (left + 2, top + randomizer.randint(2, 8)),
            randomizer.choice(["Name: Edited", "Amount: 9876", "Date: 09/11/2026", "ID: XX9944"]),
            fill=randomizer.randint(20, 105),
            font=font,
        )
    return paper, altered_box


def page_examples(image: Image.Image, altered_box: tuple[int, int, int, int] | None):
    features = extract_patch_features(image)
    labels: list[int] = []
    for index in range(len(features)):
        row, column = divmod(index, IMAGE_SIZE[0] // PATCH_SIZE)
        left, top = column * PATCH_SIZE, row * PATCH_SIZE
        right, bottom = left + PATCH_SIZE, top + PATCH_SIZE
        overlaps_edit = bool(
            altered_box
            and left < altered_box[2]
            and right > altered_box[0]
            and top < altered_box[3]
            and bottom > altered_box[1]
        )
        labels.append(int(overlaps_edit))
    return features, labels


def logistic_fit(rows: list[list[float]], labels: list[int]) -> dict[str, Any]:
    feature_count = len(rows[0])
    means = [fmean(row[index] for row in rows) for index in range(feature_count)]
    scales = [max(pstdev(row[index] for row in rows), 1e-6) for index in range(feature_count)]
    normalized = [[(value - means[i]) / scales[i] for i, value in enumerate(row)] for row in rows]
    positive = sum(labels)
    negative = len(labels) - positive
    positive_weight = min(60.0, negative / max(1, positive))
    weights = [0.0] * feature_count
    intercept = math.log((positive + 1) / (negative + 1))
    for epoch in range(32):
        gradients = [0.0] * feature_count
        intercept_gradient = 0.0
        for row, label in zip(normalized, labels):
            score = intercept + sum(weight * value for weight, value in zip(weights, row))
            probability = 1 / (1 + math.exp(-max(-30, min(30, score))))
            sample_weight = positive_weight if label else 1.0
            error = (probability - label) * sample_weight
            intercept_gradient += error
            for index, value in enumerate(row):
                gradients[index] += error * value
        learning_rate = 0.18 / math.sqrt(1 + epoch / 5)
        divisor = len(rows)
        for index in range(feature_count):
            weights[index] -= learning_rate * (gradients[index] / divisor + 0.002 * weights[index])
        intercept -= learning_rate * intercept_gradient / divisor
    return {"feature_means": means, "feature_scales": scales, "weights": weights, "intercept": intercept}


def probability(row: list[float], model: dict[str, Any]) -> float:
    score = model["intercept"] + sum(
        weight * ((value - mean) / scale)
        for value, mean, scale, weight in zip(
            row, model["feature_means"], model["feature_scales"], model["weights"]
        )
    )
    return 1 / (1 + math.exp(-max(-30, min(30, score))))


def train(output_path: Path = MODEL_PATH, seed: int = 20261213) -> dict[str, Any]:
    randomizer = random.Random(seed)
    training_rows: list[list[float]] = []
    training_labels: list[int] = []
    validation_pages: list[tuple[list[list[float]], list[int], int]] = []
    training_per_class = 36
    validation_per_class = 12

    for label in (0, 1):
        total = training_per_class + validation_per_class
        for index in range(total):
            page_seed = randomizer.randrange(1, 2**31)
            image, edited_box = synthetic_document(page_seed, bool(label))
            features, labels = page_examples(image, edited_box)
            if index < training_per_class:
                training_rows.extend(features)
                training_labels.extend(labels)
            else:
                validation_pages.append((features, labels, label))

    fitted = logistic_fit(training_rows, training_labels)
    page_scores: list[tuple[float, int]] = []
    patch_correct = 0
    patch_total = 0
    for features, labels, page_label in validation_pages:
        scores = [probability(row, fitted) for row in features]
        page_scores.append((max(scores, default=0.0), page_label))
        for score, label in zip(scores, labels):
            patch_correct += int((score >= 0.5) == bool(label))
            patch_total += 1

    candidate_thresholds = sorted(
        {0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9}
        | {round(score, 4) for score, _label in page_scores}
    )
    threshold_scores = []
    for threshold in candidate_thresholds:
        true_positive = sum(score >= threshold and label == 1 for score, label in page_scores)
        false_positive = sum(score >= threshold and label == 0 for score, label in page_scores)
        false_negative = sum(score < threshold and label == 1 for score, label in page_scores)
        precision = true_positive / max(1, true_positive + false_positive)
        recall = true_positive / max(1, true_positive + false_negative)
        f1 = 2 * precision * recall / max(1e-9, precision + recall)
        threshold_scores.append((f1, threshold, precision, recall))
    best_f1, precision, recall, threshold = max(
        (f1, precision, recall, threshold) for f1, threshold, precision, recall in threshold_scores
    )
    model = {
        "name": "DocuShield Experimental Patch Screen",
        "model_type": "pure-python logistic regression",
        "feature_version": FEATURE_VERSION,
        "training_scope": "Synthetic document edits only; not validated on real documents.",
        "training_seed": seed,
        "training_pages": training_per_class * 2,
        "validation_pages": validation_per_class * 2,
        "training_patch_count": len(training_labels),
        "threshold": threshold,
        "validation_metrics": {
            "dataset": "synthetic holdout pages",
            "patch_accuracy": round(patch_correct / max(1, patch_total), 4),
            "page_precision": round(precision, 4),
            "page_recall": round(recall, 4),
            "page_f1": round(best_f1, 4),
        },
        **fitted,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(model, indent=2), encoding="utf-8")
    return model


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=MODEL_PATH)
    parser.add_argument("--seed", type=int, default=20261213)
    args = parser.parse_args()
    model = train(args.output, args.seed)
    print(json.dumps({"model": str(args.output), **model["validation_metrics"]}, indent=2))


if __name__ == "__main__":
    main()
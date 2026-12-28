"""Only dataset/raw is eligible for training; Red Team is never read here."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import quote, quote_plus

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parents[1]
RAW_FILES = {
    "benign_payloads.csv": "Benign",
    "benign_extra_payloads.csv": "Benign",
    "sqli_payloads.csv": "SQLi",
    "xss_payloads.csv": "XSS",
    "cmdi_payloads.csv": "CMDi",
    "path_traversal_payloads.csv": "PathTraversal",
    "ssti_payloads.csv": "SSTI",
    "xxe_payloads.csv": "XXE",
}
LABELS = list(dict.fromkeys(RAW_FILES.values()))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def raw_hashes():
    return {name: sha256(ROOT / "dataset" / "raw" / name) for name in RAW_FILES}


def load_raw():
    frames = []
    for name, label in RAW_FILES.items():
        frame = pd.read_csv(ROOT / "dataset" / "raw" / name, dtype=str, keep_default_na=False,
                            engine="python")
        required = {"id", "payload", "label", "variant_group"}
        if not required.issubset(frame.columns) or frame.empty:
            raise ValueError(f"Missing required data in {name}")
        if not frame["label"].eq(label).all():
            raise ValueError(f"Unexpected labels in {name}")
        if frame[["id", "payload", "variant_group"]].eq("").any().any():
            raise ValueError(f"Empty id/payload/variant_group in {name}")
        frames.append(frame)
    data = pd.concat(frames, ignore_index=True)
    if data["id"].duplicated().any():
        raise ValueError("Duplicate sample IDs")
    if data.groupby("payload")["label"].nunique().gt(1).any():
        raise ValueError("Conflicting labels for the same payload")
    if data.groupby("variant_group")["label"].nunique().gt(1).any():
        raise ValueError("Conflicting labels in a variant group")
    return data


def split_data(data, seed=2026):
    outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    development_idx, test_idx = next(outer.split(data.payload, data.label, data.variant_group))
    development = data.iloc[development_idx]
    inner = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=seed + 1)
    train_idx, validation_idx = next(inner.split(
        development.payload, development.label, development.variant_group))
    splits = {
        "train": development.iloc[train_idx].copy(),
        "validation": development.iloc[validation_idx].copy(),
        "test": data.iloc[test_idx].copy(),
    }
    check_splits(splits)
    return splits


def check_splits(splits):
    names = list(splits)
    for i, name in enumerate(names):
        frame = splits[name]
        if set(frame.label) != set(LABELS):
            raise ValueError(f"Split {name} must contain all {len(LABELS)} classes")
        for other in names[i + 1:]:
            for column in ("id", "variant_group", "payload"):
                if set(frame[column]) & set(splits[other][column]):
                    raise ValueError(f"Leakage: {column} overlaps {name}/{other}")


def load_saved_splits(model_dir):
    """Validate the archived inputs, then rebuild each split in its original row order."""
    metadata = json.loads((model_dir / "training_metadata.json").read_text(encoding="utf-8"))
    manifest_path = model_dir / "split_manifest.csv"
    if metadata["raw_sha256"] != raw_hashes():
        raise ValueError("Raw data changed since training")
    if metadata["model_sha256"] != sha256(model_dir / "best_model.pkl"):
        raise ValueError("Model does not match training metadata")
    if metadata["manifest_sha256"] != sha256(manifest_path):
        raise ValueError("Split manifest does not match training metadata")
    data = load_raw()
    manifest = pd.read_csv(manifest_path, dtype=str, keep_default_na=False)
    if manifest.id.duplicated().any() or set(manifest.id) != set(data.id):
        raise ValueError("Split manifest must contain each raw sample exactly once")
    if set(manifest.split) != {"train", "validation", "test"}:
        raise ValueError("Invalid split names")
    joined = manifest.merge(data, on=["id", "label", "variant_group"], validate="one_to_one")
    if len(joined) != len(data):
        raise ValueError("Split labels/groups changed")
    splits = {name: part for name, part in joined.groupby("split")}
    check_splits(splits)
    return metadata, splits


def augment_training(train_set):
    """Derive encodings ONLY from training rows; keep parent group IDs.

    Applied to ALL classes, so "encoded" alone never implies "attack".
    URL/form for every row; double-URL, Base64, HTML entity, \\u escape and
    inline-comment variants on a 20% sample.
    No Red Team cases, held-out payloads or hand-written templates are inputs.
    """
    sample = train_set.sample(frac=0.2, random_state=2026)
    encoders = (
        ("url", train_set, lambda t: quote(t, safe="")),
        ("form", train_set, lambda t: quote_plus(t, safe="")),
        ("double", sample, lambda t: quote(quote(t, safe=""), safe="")),
        ("b64", sample, lambda t: base64.b64encode(t.encode()).decode()),
        ("entity", sample, lambda t: "".join(c if c.isalnum() or c == " " else f"&#{ord(c)};" for c in t)),
        ("unicode", sample, lambda t: "".join(c if c.isalnum() or c == " " else f"\\u{ord(c):04x}" for c in t)),
        ("comment", sample, lambda t: t.replace(" ", "/**/")),
    )
    variants = [train_set.copy()]
    for suffix, source, encode in encoders:
        variant = source.copy()
        variant["payload"] = variant.payload.map(encode)
        variant["id"] = variant.id + "::" + suffix
        variants.append(variant)
    return pd.concat(variants, ignore_index=True).drop_duplicates(
        subset=["payload", "label", "variant_group"]).reset_index(drop=True)

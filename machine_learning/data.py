"""Only dataset/raw is eligible for training; Red Team is never read here."""
from __future__ import annotations

import hashlib
from pathlib import Path
from urllib.parse import quote, quote_plus

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parents[1]
LABELS = ["Benign", "SQLi", "XSS"]
RAW_FILES = dict(zip(LABELS, ["benign_payloads.csv", "sqli_payloads.csv", "xss_payloads.csv"]))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def raw_hashes():
    return {name: sha256(ROOT / "dataset" / "raw" / name) for name in RAW_FILES.values()}


def load_raw():
    frames = []
    for label, name in RAW_FILES.items():
        frame = pd.read_csv(ROOT / "dataset" / "raw" / name, dtype=str, keep_default_na=False)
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
            raise ValueError(f"Split {name} must contain all three classes")
        for other in names[i + 1:]:
            for column in ("id", "variant_group", "payload"):
                if set(frame[column]) & set(splits[other][column]):
                    raise ValueError(f"Leakage: {column} overlaps {name}/{other}")


def augment_training(train_set):
    """Derive URL encodings ONLY from training rows; keep parent group IDs.

    No Red Team cases, held-out payloads or hand-written attack templates are
    inputs. Both percent-space and form-style plus-space encodings are added.
    """
    variants = [train_set.copy()]
    for suffix, encode in (("url", quote), ("form", quote_plus)):
        variant = train_set.copy()
        variant["payload"] = variant.payload.map(lambda text: encode(text, safe=""))
        variant["id"] = variant.id + "::" + suffix
        variants.append(variant)
    return pd.concat(variants, ignore_index=True).drop_duplicates(
        subset=["payload", "label", "variant_group"]).reset_index(drop=True)

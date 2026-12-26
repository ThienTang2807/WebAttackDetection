"""Importable transformers shared by training and serialized inference."""
from __future__ import annotations

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler

from preprocessing.feature_extraction import FEATURE_NAMES, to_vector
from preprocessing.preprocessing import transform


def normalized_text(payload: str) -> str:
    # A custom TF-IDF preprocessor replaces sklearn's default lowercasing.
    return transform(payload).lower()


class ManualFeatures(TransformerMixin, BaseEstimator):
    def fit(self, X, y=None):
        return self

    def transform(self, X):
        # Pass ORIGINAL payloads: encoding counters must survive normalization.
        return np.asarray([to_vector(payload) for payload in X], dtype=np.float64).reshape(-1, len(FEATURE_NAMES))

    def get_feature_names_out(self, input_features=None):
        return np.asarray(FEATURE_NAMES, dtype=object)


def make_features():
    return FeatureUnion([
        ("char_tfidf", TfidfVectorizer(
            preprocessor=normalized_text, analyzer="char", ngram_range=(2, 5),
            min_df=2, max_features=40000, sublinear_tf=True, dtype=np.float64)),
        ("manual", Pipeline([
            ("extract", ManualFeatures()),
            ("scale", StandardScaler(with_mean=False)),
        ])),
    ])

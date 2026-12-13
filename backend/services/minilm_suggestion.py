"""Experimental Bandit topic suggestions from the frozen MiniLM model."""

from functools import lru_cache
from hashlib import file_digest
import json
from pathlib import Path
from threading import Lock

from services.topic_embeddings import TextEncoder, estimate

MODEL_DIR = Path(__file__).resolve().parents[1] / "model_data"
WEIGHTS_DIR = MODEL_DIR / "minilm-weights"
MODEL_FILE = "model_qint8_arm64.onnx"
TOKENIZER_FILE = "tokenizer.json"
_encoder_lock = Lock()


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


@lru_cache(maxsize=1)
def _load():
    import numpy as np

    snapshot = json.loads((MODEL_DIR / "bandit-topics-minilm-v1.json").read_bytes())
    for filename in (MODEL_FILE, TOKENIZER_FILE):
        if digest(WEIGHTS_DIR / filename) != snapshot["weights"][filename]:
            raise ValueError(f"Unexpected MiniLM asset: {filename}")
    centers = snapshot["topics"], np.array(snapshot["centroids"])
    return TextEncoder(WEIGHTS_DIR, MODEL_FILE), centers, snapshot["review_threshold"]


def suggest_minilm_topic(description: str) -> dict:
    # Serialize initialization and use of the shared tokenizer.
    with _encoder_lock:
        encoder, centers, threshold = _load()
        vector = encoder.embed([description])[description]
    topic, score = estimate(centers, vector)
    return {
        "suggested_topic": topic,
        "cosine_similarity": round(score, 4),
        "review_threshold": threshold,
        "decision": "suggest" if topic is not None and score >= threshold else "review",
    }

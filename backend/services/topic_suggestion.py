"""Read-only, offline topic suggestions for stored Bandit messages."""

from functools import lru_cache
import json
from pathlib import Path

from services.topic_features import predict_centroids, tokenize

MODEL_PATH = Path(__file__).resolve().parents[1] / "model_data" / "bandit-topics-v1.json"


@lru_cache(maxsize=1)
def _model() -> dict:
    data = json.loads(MODEL_PATH.read_bytes())
    if data["model_version"] != 1 or data["features"] != "character_ngrams":
        raise ValueError("Unsupported experimental topic model")
    return data


def suggest_bandit_topic(description: str) -> dict:
    model = _model()
    proposed, score = predict_centroids(
        model["idf"], model["centroids"], [tokenize(description[:4000], model["features"])],
    )
    threshold = model["review_threshold"]
    return {
        "suggested_topic": proposed,
        "cosine_similarity": round(score, 4),
        "review_threshold": threshold,
        "decision": "suggest" if proposed and score >= threshold else "review",
    }


def compare_bandit_topics(description: str) -> dict:
    results = {}
    try:
        results["tfidf"] = suggest_bandit_topic(description)
    except (OSError, ValueError, KeyError):
        results["tfidf"] = {"decision": "unavailable"}

    try:
        from services.minilm_suggestion import suggest_minilm_topic

        results["minilm"] = suggest_minilm_topic(description)
    except (OSError, ValueError, KeyError, ImportError, RuntimeError):
        results["minilm"] = {"decision": "unavailable"}
    return results

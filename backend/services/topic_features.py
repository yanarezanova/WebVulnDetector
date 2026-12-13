"""Shared text features for the offline experiment and the optional model preview."""

from collections import Counter, defaultdict
from math import isclose, sqrt
import re


def tokenize(description, features):
    description = re.sub(r"\[[^\]]*omitted\]", "", description)
    words = re.findall(r"[a-z0-9]+", description.lower())
    if features == "words":
        return Counter(words)
    grams = Counter()
    for word in words:
        padded_word = f"^{word}$"
        for size in (3, 4, 5):
            grams.update(padded_word[i:i + size] for i in range(len(padded_word) - size + 1))
    return grams


def unit_vector(weights):
    norm = sqrt(sum(weight ** 2 for weight in weights.values()))
    return {term: weight / norm for term, weight in weights.items()} if norm else {}


def mean_vector(vectors):
    totals = defaultdict(float)
    for vector in vectors:
        for term, weight in vector.items():
            totals[term] += weight / len(vectors)
    return totals


def tfidf_vector(counts, idf):
    return unit_vector({term: count * idf[term] for term, count in counts.items() if term in idf})


def predict_centroids(idf, centroids, test_descriptions):
    query = unit_vector(mean_vector([tfidf_vector(counts, idf) for counts in test_descriptions]))
    scores = {
        topic: sum(weight * centroid.get(term, 0) for term, weight in query.items())
        for topic, centroid in centroids.items()
    }
    best_topic, best_score = max(scores.items(), key=lambda pair: pair[1])
    tied = sum(isclose(score, best_score, abs_tol=1e-12) for score in scores.values()) > 1
    selected_topic = best_topic if best_score > 0 and not tied else None
    return selected_topic, best_score



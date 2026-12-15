"""Owner-scoped finding groups, confirmed labels and a lightweight local text model."""

from collections import Counter, defaultdict
from functools import lru_cache
import gzip
from hashlib import sha256
import json
from math import log
import os
from pathlib import Path
import re
from types import SimpleNamespace

from models import FindingLabel, FindingReviewModel, Scan, ScanStatus, Vulnerability
from services.topic_features import mean_vector, tfidf_vector, tokenize, unit_vector


SOURCES = {"SAST", "Semgrep", "DAST", "Infrastructure"}
RESULT_STATES = (ScanStatus.COMPLETED, ScanStatus.PARTIAL)
FEATURES = "character_ngrams"
MIN_GROUPS_PER_TOPIC = 2
MIN_SCORE = 0.55
MIN_MARGIN = 0.12
FILE_PERMISSIONS = "Права доступа к файлам"
EXCEPTION_HANDLING = "Проверки и обработка исключений"
FILE_PATHS = "Обработка путей к файлам"
COOKIE_SETTINGS = "Безопасность cookie и сессий"
MODE_CHANGE = re.compile(r"\b(?:chmod|fchmod|lchmod)\b", re.IGNORECASE)
PERMISSION_HANDLER = re.compile(
    r"\b(?:except|catch(?:es|ing)?|handl(?:e[sd]?|ing))\b[^.!?\n]{0,80}\bPermissionError\b"
    r"|\bPermissionError\b[^.!?\n]{0,55}\b(?:handler|caught|handled)\b",
    re.IGNORECASE,
)
MODE_MENTION = re.compile(
    r"\b(?:comment|docstring|documentation)\b[^.!?\n]{0,40}\b(?:mentions?|describes?|references?)\b"
    r"[^.!?\n]{0,32}\b(?:chmod|fchmod|lchmod)\b"
    r"|\b(?:does not|doesn't|never|without)\s+(?:(?:call|run|use|invoke|issuing|calling|running|using)"
    r"\s+)?(?:\w+\.)?(?:chmod|fchmod|lchmod)\b",
    re.IGNORECASE,
)
MODE_ACTION = re.compile(
    r"\b(?:chmod|fchmod|lchmod)\s*\("
    r"|\b(?:calls?|uses?|applies|applied|issues?|invokes?|runs?|using|via|through|delegates?)\s+"
    r"(?:(?:to|a|an|the)\s+)?(?:\w+\.)?(?:chmod|fchmod|lchmod)\b",
    re.IGNORECASE,
)
MAX_CONTEXT_SCORE_GAP = 0.05
PATH_BOUNDARY = re.compile(r"\b(?:relative_to|is_relative_to|commonpath|safe_join)\b", re.IGNORECASE)


def finding_title(finding):
    return finding.scanner_title or finding.vuln_type or "Замечание"


def group_key(finding):
    title = " ".join(finding_title(finding).casefold().split())
    # Without a rule ID, require the same message template and CWE.
    identity = ["rule", finding.scanner_rule_id] if finding.scanner_rule_id else [
        "text", title, " ".join((finding.description or "").casefold().split()), finding.cwe_id,
    ]
    return sha256(json.dumps([finding.source, *identity]).encode()).hexdigest()


def can_review(finding):
    # OpenVAS reports have no category by design, although the groups can be labelled.
    return finding.source in SOURCES and (finding.source == "Infrastructure"
                                          or finding.classification_method != "disabled")


def label_map(db, user_id):
    return {entry.group_key: entry for entry in db.query(FindingLabel).filter_by(user_id=user_id)}


def effective_category(finding, labels):
    label = labels.get(group_key(finding)) if labels and can_review(finding) else None
    return (label.category, "human_label") if label else (finding.category, finding.classification_method)


def ordered_findings(db, scan_id):
    return (db.query(Vulnerability).filter_by(scan_id=scan_id)
            .order_by(Vulnerability.created_at, Vulnerability.id))


def groups_for_scan(db, scan_id):
    groups = {}
    for finding in ordered_findings(db, scan_id):
        if not can_review(finding):
            continue
        key = group_key(finding)
        group = groups.setdefault(key, {
            "key": key, "source": finding.source, "title": finding_title(finding),
            "rule": finding.scanner_rule_id, "cwe": finding.cwe_id, "count": 0,
            "examples": [], "categories": set(), "pending": False, "training_text": "",
        })
        group["count"] += 1
        if not finding.category:
            group["pending"] = True
        else:
            group["categories"].add(finding.category)
        if len(group["examples"]) < 3:
            group["examples"].append({
                "location": finding.affected_file, "line": finding.line_number,
                "description": (finding.description or "")[:900],
            })
        if not group["training_text"]:
            group["training_text"] = (finding_title(finding)[:400] + " " + (finding.description or "")[:1600]).strip()
    return groups


def group_suggestion(model, group, labels):
    if group["key"] in labels:
        return None
    return suggest(model, group["training_text"])


def review_notifications(db, user_id):
    labels = label_map(db, user_id)
    rows = (db.query(Scan.id, Scan.project_name, Vulnerability)
            .join(Vulnerability, Vulnerability.scan_id == Scan.id)
            .filter(Scan.owner_user_id == user_id, Scan.status.in_(RESULT_STATES),
                    Vulnerability.category.is_(None), Vulnerability.source.in_(SOURCES))
            .order_by(Scan.uploaded_at.desc(), Scan.id))
    pending = {}
    for scan_id, name, finding in rows.yield_per(200):
        if not can_review(finding):
            continue
        key = group_key(finding)
        if key not in labels:
            pending.setdefault(scan_id, (name, set()))[1].add(key)
    return [{"scan_id": scan_id, "project_name": name, "count": len(keys)}
            for scan_id, (name, keys) in pending.items()]


def train(db, user_id):
    """Fit IDF weights and category centroids from unique, human-labelled templates."""
    labels = label_map(db, user_id).values()
    # Identical messages from different tools still count as one training template.
    templates = defaultdict(set)
    for entry in labels:
        text = " ".join(entry.training_text.casefold().split())
        templates[text].add(entry.category)
    by_category = defaultdict(list)
    for text, categories in templates.items():
        if len(categories) == 1 and (terms := tokenize(text, FEATURES)):
            by_category[next(iter(categories))].append(terms)
    by_category = {name: examples for name, examples in by_category.items()
                   if len(examples) >= MIN_GROUPS_PER_TOPIC}
    documents = [terms for examples in by_category.values() for terms in examples]
    frequency = Counter(term for terms in documents for term in terms)
    idf = {term: 1 + log((1 + len(documents)) / (1 + count))
           for term, count in frequency.items()}
    centroids = {name: unit_vector(mean_vector([tfidf_vector(terms, idf) for terms in examples]))
                 for name, examples in by_category.items()}
    model = db.get(FindingReviewModel, user_id)
    if model is None:
        model = FindingReviewModel(user_id=user_id, version=0)
        db.add(model)
    model.version += 1
    model.snapshot = {"idf": idf, "centroids": centroids}
    return model


@lru_cache(maxsize=1)
def released_model():
    path = Path(__file__).resolve().parents[1] / "model_data" / "finding-review-v13.json.gz"
    with gzip.open(path, "rt", encoding="utf-8") as release:
        data = json.load(release)
    return SimpleNamespace(version=data["version"], snapshot=data["snapshot"])


def suggestion_model(db, user_id, model=None):
    if model is None:
        model = db.get(FindingReviewModel, user_id)
    if os.getenv("WEBVULN_REVIEW_BASELINE") == "1" and (
        model is None or len(model.snapshot["centroids"]) < 2
    ):
        return released_model()
    return model


def model_info(model, label_count):
    centroids = model.snapshot["centroids"] if model else {}
    return {"version": model.version if model else None, "label_count": label_count,
            "topic_count": len(centroids), "ready": len(centroids) >= 2}


def file_permission_context(text, ignore_mentions=False):
    mode_text = MODE_MENTION.sub("", text) if ignore_mentions else text
    changes_mode = bool(MODE_CHANGE.search(mode_text))
    handles_error = bool(PERMISSION_HANDLER.search(text))
    if changes_mode == handles_error:
        return None
    return FILE_PERMISSIONS if changes_mode else EXCEPTION_HANDLING


def contextual_permission_suggestion(text, context, ranking, thresholds):
    """Resolve close scores when the text names an action or an exception handler."""
    if context not in thresholds:
        return None
    if context == FILE_PERMISSIONS and not MODE_ACTION.search(MODE_MENTION.sub("", text)):
        return None
    scores = {topic: score for score, topic in ranking}
    opposite = EXCEPTION_HANDLING if context == FILE_PERMISSIONS else FILE_PERMISSIONS
    if context not in scores or opposite not in scores:
        return None
    score = scores[context]
    if (
        score >= thresholds[context]
        and score - scores[opposite] >= MIN_MARGIN
        and ranking[0][0] - score <= MAX_CONTEXT_SCORE_GAP
    ):
        return {"category": context, "similarity": round(score, 2)}
    return None


def contextual_path_suggestion(text, ranking, thresholds):
    """Use a lower path threshold only for an explicit path-boundary operation."""
    if FILE_PATHS not in thresholds or not PATH_BOUNDARY.search(text):
        return None
    if MODE_CHANGE.search(MODE_MENTION.sub("", text)) or PERMISSION_HANDLER.search(text):
        return None
    scores = {topic: score for score, topic in ranking}
    if FILE_PATHS not in scores:
        return None
    score = scores[FILE_PATHS]
    alternatives = max(scores.get(topic, 0) for topic in (
        FILE_PERMISSIONS, EXCEPTION_HANDLING, COOKIE_SETTINGS,
    ))
    if (
        score >= thresholds[FILE_PATHS]
        and score - alternatives >= MIN_MARGIN
        and ranking[0][0] - score <= MAX_CONTEXT_SCORE_GAP
    ):
        return {"category": FILE_PATHS, "similarity": round(score, 2)}
    return None


def suggest(model, text):
    if model is None or len(model.snapshot["centroids"]) < 2:
        return None
    query = tfidf_vector(tokenize(text, FEATURES), model.snapshot["idf"])
    ranking = sorted(
        ((sum(weight * centroid.get(term, 0) for term, weight in query.items()), topic)
         for topic, centroid in model.snapshot["centroids"].items()),
        reverse=True,
    )
    (score, topic), (second, _) = ranking[:2]
    thresholds = model.snapshot.get("topic_min_scores", {})
    minimum_score = thresholds.get(topic, MIN_SCORE)
    resolve_context = model.snapshot.get("file_permission_disambiguation", False)
    if resolve_context:
        context = file_permission_context(text, ignore_mentions=True)
        if decision := contextual_permission_suggestion(text, context, ranking, thresholds):
            return decision
    if model.snapshot.get("file_permission_context") and topic in (FILE_PERMISSIONS, EXCEPTION_HANDLING):
        context = file_permission_context(text, ignore_mentions=resolve_context)
        if context and context != topic:
            return None
        if context != topic:
            minimum_score = MIN_SCORE
    if model.snapshot.get("path_boundary_context"):
        if decision := contextual_path_suggestion(text, ranking, thresholds):
            return decision
        if topic == FILE_PATHS:
            minimum_score = MIN_SCORE
    return {"category": topic, "similarity": round(score, 2)} if (
        score >= minimum_score and score - second >= MIN_MARGIN
    ) else None

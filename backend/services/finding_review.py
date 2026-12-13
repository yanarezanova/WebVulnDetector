"""Owner-scoped finding groups, confirmed labels and a lightweight local text model."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
from math import log

from models import FindingLabel, FindingReviewModel, Scan, ScanStatus, Vulnerability
from services.topic_features import mean_vector, tfidf_vector, tokenize, unit_vector


SOURCES = {"SAST", "Semgrep", "DAST", "Infrastructure"}
RESULT_STATES = (ScanStatus.COMPLETED, ScanStatus.PARTIAL)
FEATURES = "character_ngrams"
MIN_GROUPS_PER_TOPIC = 2
MIN_SCORE = 0.55
MIN_MARGIN = 0.12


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


def model_info(model, label_count):
    centroids = model.snapshot["centroids"] if model else {}
    return {"version": model.version if model else None, "label_count": label_count,
            "topic_count": len(centroids), "ready": len(centroids) >= 2}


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
    return {"category": topic, "similarity": round(score, 2)} if (
        score >= MIN_SCORE and score - second >= MIN_MARGIN
    ) else None

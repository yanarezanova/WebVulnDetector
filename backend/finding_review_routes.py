"""Review queue and in-app reminders for the signed-in owner."""

import json
import os
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, StringConstraints

from database import SessionLocal
from models import FindingLabel, FindingReviewModel, User
from services.finding_review import (
    group_suggestion, groups_for_scan, label_map, model_info, review_notifications, suggestion_model, train,
)
from services.scan_access import require_same_origin, require_scan_results
from services.user_access import record_audit, require_user


router = APIRouter(prefix="/api")
PAGE_SIZE = 15


class ReviewLabel(BaseModel):
    category: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


def saved_comparison(scan_id):
    """Return the frozen project-holdout scores for the evaluation card."""
    for variable in (
        "VKR_REVIEW_EVALUATION_V11", "VKR_REVIEW_EVALUATION_V10",
        "VKR_REVIEW_EVALUATION_V9", "VKR_REVIEW_EVALUATION_V8",
    ):
        location = os.environ.get(variable)
        if not location:
            continue
        try:
            report = json.loads(Path(location).read_text())
        except (OSError, ValueError):
            continue
        if report.get("display_scan_id") == scan_id:
            return {
                "holdout": {name: result["counts"] for name, result in report["holdout"].items()},
                "holdout_size": len(report["samples"]["holdout"]),
                "deployed_variant": report["deployed_variant"],
                "native_observation_count": sum(report.get("native_rule_counts", {}).values()),
                "zap_alert_count": report.get("zap_alert_count", 0),
            }
    location = os.environ.get("VKR_REVIEW_EVALUATION_V7")
    if location:
        try:
            report = json.loads(Path(location).read_text())
        except (OSError, ValueError):
            report = {}
        if report.get("display_scan_id") == scan_id:
            return {
                "holdout": {name: result["counts"] for name, result in report["holdout"].items()},
                "holdout_size": len(report["samples"]["holdout"]),
                "tested_threshold": report["selected_permissions_threshold"],
                "active_threshold": report["deployed_permissions_threshold"],
            }
    location = os.environ.get("VKR_REVIEW_EVALUATION_V6")
    if location:
        try:
            report = json.loads(Path(location).read_text())
        except (OSError, ValueError):
            report = {}
        if report.get("display_scan_id") == scan_id:
            return {
                "holdout": {name: result["counts"] for name, result in report["holdout"].items()},
                "holdout_size": len(report["samples"]["holdout"]),
            }
    location = os.environ.get("VKR_REVIEW_EVALUATION")
    if not location:
        return None
    try:
        report = json.loads(Path(location).read_text())
    except (OSError, ValueError):
        return None
    if report.get("cards", {}).get("holdout") != scan_id:
        return None
    return {
        "holdout": {name: result["counts"] for name, result in report["holdout"].items()},
        "cookie_path": {
            name: result["counts"] for name, result in report["prior_cookie_path_holdout"].items()
        },
    }


@router.get("/finding-review/notifications")
def notifications(user: User = Depends(require_user)):
    with SessionLocal() as db:
        return review_notifications(db, user.id)


@router.get("/scans/{scan_id}/finding-review")
def list_groups(
    scan_id: str, view: Literal["pending", "all"] = "pending",
    offset: int = Query(default=0, ge=0), user: User = Depends(require_user),
):
    with SessionLocal() as db:
        require_scan_results(db, scan_id, user.id)
        labels = label_map(db, user.id)
        model = suggestion_model(db, user.id)
        groups = list(groups_for_scan(db, scan_id).values())
        pending_groups = [
            group for group in groups if group["pending"] and group["key"] not in labels
        ]
        suggestions = {
            group["key"]: group_suggestion(model, group, labels) for group in pending_groups
        }
        with_suggestion = sum(item is not None for item in suggestions.values())
        shown = groups if view == "all" else pending_groups
        for group in shown[offset:offset + PAGE_SIZE]:
            label = labels.get(group["key"])
            group["confirmed_category"] = label.category if label else None
            group["suggestion"] = suggestions.get(group["key"])
            if not label and not group["pending"]:
                group["suggestion"] = group_suggestion(model, group, labels)
            group.pop("training_text")
            group["categories"] = sorted(group["categories"])
        return {
            "groups": shown[offset:offset + PAGE_SIZE], "offset": offset, "page_size": PAGE_SIZE,
            "total": len(shown), "pending": len(pending_groups),
            "pending_with_suggestion": with_suggestion,
            "pending_without_suggestion": len(pending_groups) - with_suggestion,
            "saved_comparison": saved_comparison(scan_id),
            "categories": sorted({x.category for x in labels.values()} |
                                 {category for group in groups for category in group["categories"]}),
            "model": model_info(model, len(labels)),
        }


@router.put("/scans/{scan_id}/finding-review/{key}", dependencies=[Depends(require_same_origin)])
def save_label(scan_id: str, key: str, payload: ReviewLabel, user: User = Depends(require_user)):
    with SessionLocal.begin() as db:
        # Serialize labels and model updates across the owner's tabs and scans.
        db.query(User.id).filter_by(id=user.id).with_for_update().one()
        require_scan_results(db, scan_id, user.id, lock=True)
        group = groups_for_scan(db, scan_id).get(key)
        if group is None:
            raise HTTPException(404, "Группа замечаний не найдена.")
        label = db.get(FindingLabel, (user.id, key))
        if label is None:
            label = FindingLabel(user_id=user.id, group_key=key)
            db.add(label)
        model = db.get(FindingReviewModel, user.id)
        if label.category != payload.category:
            label.category = payload.category
            label.training_text = group["training_text"]
            db.flush()
            model = train(db, user.id)
            record_audit(db, "finding_group_labelled", user.id, scan_id=scan_id)
        return model_info(suggestion_model(db, user.id, model), len(label_map(db, user.id)))

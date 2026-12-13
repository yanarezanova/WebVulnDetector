"""Review queue and in-app reminders for the signed-in owner."""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, StringConstraints

from database import SessionLocal
from models import FindingLabel, FindingReviewModel, User
from services.finding_review import groups_for_scan, label_map, model_info, review_notifications, suggest, train
from services.scan_access import require_same_origin, require_scan_results
from services.user_access import record_audit, require_user


router = APIRouter(prefix="/api")
PAGE_SIZE = 15


class ReviewLabel(BaseModel):
    category: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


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
        model = db.get(FindingReviewModel, user.id)
        groups = list(groups_for_scan(db, scan_id).values())
        pending = sum(group["pending"] and group["key"] not in labels for group in groups)
        shown = groups if view == "all" else [
            group for group in groups if group["pending"] and group["key"] not in labels
        ]
        for group in shown[offset:offset + PAGE_SIZE]:
            label = labels.get(group["key"])
            text = group.pop("training_text")
            group["confirmed_category"] = label.category if label else None
            group["suggestion"] = None if label else suggest(model, text)
            group["categories"] = sorted(group["categories"])
        return {
            "groups": shown[offset:offset + PAGE_SIZE], "offset": offset, "page_size": PAGE_SIZE,
            "total": len(shown), "pending": pending,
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
        return model_info(model, len(label_map(db, user.id)))

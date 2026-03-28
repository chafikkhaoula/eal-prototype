import json
import os
from typing import Any
from app.core.config import settings


def _ensure_store_dir() -> None:
    os.makedirs(os.path.dirname(settings.RECEIPT_QUEUE_PATH), exist_ok=True)


def load_queue() -> list[dict[str, Any]]:
    _ensure_store_dir()
    if not os.path.exists(settings.RECEIPT_QUEUE_PATH):
        return []
    with open(settings.RECEIPT_QUEUE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_queue(items: list[dict[str, Any]]) -> None:
    _ensure_store_dir()
    with open(settings.RECEIPT_QUEUE_PATH, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2)


def enqueue_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    items = load_queue()
    items.append(receipt)
    save_queue(items)
    return {
        "queued": True,
        "queueLength": len(items),
        "receiptId": receipt["id"],
    }


def flush_queue(writer) -> dict[str, Any]:
    items = load_queue()
    written = []
    failed = []

    remaining = []

    for receipt in items:
        try:
            writer(receipt)
            written.append(receipt["id"])
        except Exception as exc:
            failed.append({
                "receiptId": receipt.get("id", ""),
                "error": str(exc),
            })
            remaining.append(receipt)

    save_queue(remaining)

    return {
        "attempted": len(items),
        "writtenCount": len(written),
        "failedCount": len(failed),
        "remainingCount": len(remaining),
        "writtenReceiptIds": written,
        "failures": failed,
    }

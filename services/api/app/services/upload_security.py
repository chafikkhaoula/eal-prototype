from dataclasses import dataclass
from typing import Protocol
from uuid import uuid4


MAX_UPLOAD_BYTES = 10 * 1024 * 1024

ALLOWED_MEDIA_TYPES = {
    ".pdf": "application/pdf",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
}


class UploadLike(Protocol):
    filename: str | None
    content_type: str | None

    async def read(self, size: int = -1) -> bytes:
        ...


class UploadValidationError(ValueError):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class ValidatedUpload:
    content: bytes
    content_type: str
    original_filename: str
    safe_filename: str

    @property
    def size(self) -> int:
        return len(self.content)


def _basename(filename: str) -> str:
    return filename.replace("\\", "/").rsplit("/", 1)[-1].strip()


def _extension(filename: str) -> str:
    basename = _basename(filename)
    if "." not in basename:
        return ""
    return f".{basename.rsplit('.', 1)[-1].lower()}"


def detect_media_type(content: bytes) -> str | None:
    if content.startswith(b"%PDF-"):
        return "application/pdf"

    if content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"

    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"

    return None


async def validate_upload(
    file: UploadLike,
    *,
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> ValidatedUpload:
    original_filename = _basename(file.filename or "")
    extension = _extension(original_filename)

    if extension not in ALLOWED_MEDIA_TYPES:
        raise UploadValidationError(
            415,
            "Unsupported file format. Allowed formats: PDF, JPEG, and PNG.",
        )

    content = await file.read(max_bytes + 1)

    if not content:
        raise UploadValidationError(400, "Uploaded file is empty.")

    if len(content) > max_bytes:
        limit_mb = max_bytes / (1024 * 1024)
        raise UploadValidationError(
            413,
            f"Uploaded file exceeds the {limit_mb:g} MB limit.",
        )

    expected_media_type = ALLOWED_MEDIA_TYPES[extension]
    detected_media_type = detect_media_type(content)

    if detected_media_type != expected_media_type:
        raise UploadValidationError(
            415,
            "File content does not match its declared extension.",
        )

    declared_media_type = (
        (file.content_type or "")
        .split(";", 1)[0]
        .strip()
        .lower()
    )

    if declared_media_type not in {
        "",
        "application/octet-stream",
        expected_media_type,
    }:
        raise UploadValidationError(
            415,
            "Declared content type does not match the uploaded file.",
        )

    return ValidatedUpload(
        content=content,
        content_type=expected_media_type,
        original_filename=original_filename,
        safe_filename=f"{uuid4().hex}{extension}",
    )

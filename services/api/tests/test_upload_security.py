import asyncio
import re
import unittest

from app.services.upload_security import (
    UploadValidationError,
    detect_media_type,
    validate_upload,
)


class FakeUpload:
    def __init__(
        self,
        filename: str,
        content_type: str,
        content: bytes,
    ):
        self.filename = filename
        self.content_type = content_type
        self._content = content

    async def read(self, size: int = -1) -> bytes:
        if size < 0:
            return self._content
        return self._content[:size]


def validate(file: FakeUpload, *, max_bytes: int = 1024):
    return asyncio.run(
        validate_upload(file, max_bytes=max_bytes)
    )


class UploadSecurityTests(unittest.TestCase):
    def test_accepts_pdf_and_generates_safe_filename(self):
        result = validate(
            FakeUpload(
                "../../Patient Name.pdf",
                "application/pdf",
                b"%PDF-1.7\nclinical-document",
            )
        )

        self.assertEqual(result.original_filename, "Patient Name.pdf")
        self.assertEqual(result.content_type, "application/pdf")
        self.assertEqual(result.size, 26)
        self.assertRegex(
            result.safe_filename,
            re.compile(r"^[0-9a-f]{32}[.]pdf$"),
        )
        self.assertNotIn("Patient", result.safe_filename)

    def test_accepts_jpeg_signature(self):
        result = validate(
            FakeUpload(
                "scan.JPEG",
                "image/jpeg",
                b"\xff\xd8\xff\xe0clinical-image",
            )
        )

        self.assertEqual(result.content_type, "image/jpeg")
        self.assertTrue(result.safe_filename.endswith(".jpeg"))

    def test_accepts_png_signature(self):
        content = b"\x89PNG\r\n\x1a\nclinical-image"
        result = validate(
            FakeUpload(
                r"C:\fakepath\scan.png",
                "image/png",
                content,
            )
        )

        self.assertEqual(result.original_filename, "scan.png")
        self.assertEqual(detect_media_type(content), "image/png")

    def test_rejects_disallowed_extension(self):
        with self.assertRaises(UploadValidationError) as captured:
            validate(
                FakeUpload(
                    "payload.exe",
                    "application/octet-stream",
                    b"MZ-not-a-clinical-document",
                )
            )

        self.assertEqual(captured.exception.status_code, 415)

    def test_rejects_signature_mismatch(self):
        with self.assertRaises(UploadValidationError) as captured:
            validate(
                FakeUpload(
                    "fake.pdf",
                    "application/pdf",
                    b"not-a-pdf",
                )
            )

        self.assertEqual(captured.exception.status_code, 415)

    def test_rejects_declared_content_type_mismatch(self):
        with self.assertRaises(UploadValidationError) as captured:
            validate(
                FakeUpload(
                    "scan.png",
                    "text/html",
                    b"\x89PNG\r\n\x1a\nclinical-image",
                )
            )

        self.assertEqual(captured.exception.status_code, 415)

    def test_rejects_file_above_limit(self):
        with self.assertRaises(UploadValidationError) as captured:
            validate(
                FakeUpload(
                    "large.pdf",
                    "application/pdf",
                    b"%PDF-" + (b"x" * 20),
                ),
                max_bytes=16,
            )

        self.assertEqual(captured.exception.status_code, 413)

    def test_rejects_empty_file(self):
        with self.assertRaises(UploadValidationError) as captured:
            validate(
                FakeUpload(
                    "empty.pdf",
                    "application/pdf",
                    b"",
                )
            )

        self.assertEqual(captured.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()

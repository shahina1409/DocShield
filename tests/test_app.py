from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path

from PIL import Image
import pymupdf

from docushield_ml import analyze_document
from tampering_model import screen_image
from train_tampering_model import synthetic_document


TEST_ROOT = tempfile.TemporaryDirectory(prefix="docushield-tests-")
os.environ["DOCUSHIELD_DATABASE"] = str(Path(TEST_ROOT.name) / "test.sqlite3")

import app as app_module


app_module.UPLOAD_DIR = Path(TEST_ROOT.name) / "uploads"
app_module.app.config.update(TESTING=True, SECRET_KEY="test-secret-for-isolated-tests")


class DocuShieldWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = app_module.app.test_client()
        self.csrf = self.client.get("/api/session").json["csrf_token"]

    def post_json(self, path: str, payload: dict[str, str], csrf: str | None = None):
        return self.client.post(path, json=payload, headers={"X-CSRF-Token": csrf or self.csrf})

    @staticmethod
    def png_bytes() -> bytes:
        buffer = io.BytesIO()
        Image.new("RGB", (40, 30), (246, 248, 246)).save(buffer, format="PNG")
        return buffer.getvalue()

    @staticmethod
    def searchable_pdf_bytes(name: str, email: str) -> bytes:
        document = pymupdf.open()
        page = document.new_page()
        page.insert_text((72, 90), f"Name: {name}\nEmail: {email}\nReference No: DS12345")
        return document.tobytes()

    def register(self, email: str):
        response = self.post_json(
            "/api/register",
            {"name": "Test Reviewer", "email": email, "password": "valid-test-password"},
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        self.csrf = response.get_json()["csrf_token"]
        return response

    def test_auth_upload_reports_and_user_isolation(self) -> None:
        self.assertEqual(self.client.get("/api/reports").status_code, 401)
        self.register("reviewer-one@example.test")

        upload = self.client.post(
            "/api/upload",
            data={
                "category": "Identity proof",
                "compare": "true",
                "visual_checks": "true",
                "documents": (io.BytesIO(self.png_bytes()), "identity.png"),
            },
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(upload.status_code, 201, upload.get_json())
        report = upload.get_json()["reports"][0]
        self.assertNotEqual(report["status"], "Verified")
        self.assertTrue(report["tampering_signal"]["available"])
        self.assertTrue(report["tampering_signal"]["experimental"])
        self.assertGreaterEqual(report["tampering_signal"]["risk_score"], 0)
        self.assertLessEqual(report["tampering_signal"]["risk_score"], 1)

        detail = self.client.get(f"/api/reports/{report['id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("fields", detail.get_json()["report"])
        original_file = self.client.get(f"/api/reports/{report['id']}/file")
        self.assertEqual(original_file.status_code, 200)
        original_file.close()
        notice = self.client.get(f"/api/reports/{report['id']}/download").get_json()["notice"]
        self.assertIn("not proof of authenticity", notice)

        settings = self.client.patch(
            "/api/settings", json={"crossCompare": False}, headers={"X-CSRF-Token": self.csrf}
        )
        self.assertEqual(settings.status_code, 200)
        self.assertFalse(settings.get_json()["settings"]["crossCompare"])

        second_client = app_module.app.test_client()
        second_csrf = second_client.get("/api/session").json["csrf_token"]
        second_register = second_client.post(
            "/api/register",
            json={"name": "Another Reviewer", "email": "reviewer-two@example.test", "password": "valid-test-password"},
            headers={"X-CSRF-Token": second_csrf},
        )
        self.assertEqual(second_register.status_code, 201)
        self.assertEqual(second_client.get(f"/api/reports/{report['id']}").status_code, 404)

        invalid = self.client.post(
            "/api/upload",
            data={"documents": (io.BytesIO(b"\x89PNG\r\n\x1a\nnot-an-image"), "broken.png")},
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(len(self.client.get("/api/reports").get_json()["reports"]), 1)

        no_csrf = self.client.post("/api/logout", json={})
        self.assertEqual(no_csrf.status_code, 400)
        logout = self.client.post("/api/logout", json={}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/api/reports").status_code, 401)

        self.csrf = logout.get_json()["csrf_token"]
        invalid_login = self.post_json(
            "/api/login", {"email": "reviewer-one@example.test", "password": "incorrect-password"}
        )
        self.assertEqual(invalid_login.status_code, 401)
        valid_login = self.post_json(
            "/api/login", {"email": "reviewer-one@example.test", "password": "valid-test-password"}
        )
        self.assertEqual(valid_login.status_code, 200)

    def test_searchable_pdf_extracts_text_without_tesseract(self) -> None:
        pdf_path = Path(TEST_ROOT.name) / "searchable.pdf"
        document = pymupdf.open()
        page = document.new_page()
        page.insert_text((72, 90), "Name: Nisha Kapoor\nEmail: nisha@example.test\nReference No: DS12345")
        document.save(pdf_path)
        document.close()

        result = analyze_document(pdf_path, ".pdf", include_visual_checks=False)

        self.assertEqual(result["extraction_method"], "PDF text layer")
        self.assertTrue(result["extraction_available"])
        self.assertFalse(result["ocr_available"])
        self.assertIn("nisha@example.test", result["fields"]["emails"])
        self.assertIn("Nisha Kapoor", result["fields"]["names"])

    def test_upload_batch_reports_cross_document_differences(self) -> None:
        self.register("comparison@example.test")
        response = self.client.post(
            "/api/upload",
            data={
                "category": "Academic certificate",
                "compare": "true",
                "documents": [
                    (io.BytesIO(self.searchable_pdf_bytes("Nisha Kapoor", "nisha@example.test")), "first.pdf"),
                    (io.BytesIO(self.searchable_pdf_bytes("Aarav Sharma", "aarav@example.test")), "second.pdf"),
                ],
            },
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": self.csrf},
        )

        self.assertEqual(response.status_code, 201, response.get_json())
        reports = response.get_json()["reports"]
        self.assertEqual(len(reports), 2)
        for report in reports:
            self.assertEqual(report["status"], "Review recommended")
            self.assertTrue(any("names differ" in finding for finding in report["findings"]))
            self.assertTrue(any("emails differ" in finding for finding in report["findings"]))

    def test_synthetic_model_flags_edited_demo_page(self) -> None:
        clean_page, _ = synthetic_document(121, False)
        edited_page, _ = synthetic_document(122, True)
        clean_signal = screen_image(clean_page)
        edited_signal = screen_image(edited_page)

        self.assertTrue(clean_signal["available"])
        self.assertFalse(clean_signal["review_recommended"])
        self.assertTrue(edited_signal["review_recommended"])
        self.assertTrue(edited_signal["experimental"])


if __name__ == "__main__":
    unittest.main()
# DocuShield

DocuShield is a Flask document-review application with a browser frontend, private per-user uploads, OCR extraction, cross-document field comparison, and downloadable reports.

## Run locally

1. Create and activate a Python virtual environment.
2. Install Python dependencies with `pip install -r requirements.txt`.
3. Install the Tesseract OCR application and make its executable available on `PATH`. On Windows, use the Tesseract Windows installer; set `TESSERACT_CMD` to the full executable path if it is not on `PATH`. Searchable PDFs can use their embedded text layer without Tesseract, while scanned PDFs and image uploads need it.
4. Set a persistent `DOCUSHIELD_SECRET_KEY` before deploying. For local development, the app generates an ephemeral key automatically.
5. Start the server with `python app.py` and open `http://127.0.0.1:5055`.

In Windows PowerShell, run ` $env:PORT = "5055" ` before ` .\.venv\Scripts\python.exe app.py ` if you need to choose a different port.

The first account is created through **Create an account**. SQLite data and uploaded files are stored under the ignored `instance/` directory. Uploads are limited to five PDF/JPG/JPEG/PNG files per request and 10 MB per file.

## Analysis limitations

OCR uses Tesseract and renders scanned PDF pages with PyMuPDF. Searchable PDFs use their embedded text when present. OCR fields and cross-document comparisons are review aids, not proof of identity or authenticity. Image recompression metrics are descriptive only. DocuShield does not load arbitrary pickle files.

## Experimental model prototype

Run `python train_tampering_model.py` to regenerate `models/tampering_model.json`. The included logistic-regression prototype was trained and validated only on generated synthetic document pages and synthetic edits. Its holdout metrics describe that synthetic generator, not real documents. The app labels every score experimental; do not use it to authenticate documents or make decisions. Replace/retrain it with a properly licensed, representative, human-labelled dataset and independent real-world validation before operational use. The model is plain JSON weights; no pickle is loaded.
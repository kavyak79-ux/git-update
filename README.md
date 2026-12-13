<<<<<<< HEAD
# PrivacyGuard (core build)
Needs Python 3.10+, MySQL 8, Node (frontend tooling only) and Tesseract with English data.

    mysql -u root -p < backend/schema.sql
    # in MySQL: CREATE USER 'privacyguard'@'localhost' IDENTIFIED BY 'change-me';
    #           GRANT SELECT,INSERT,UPDATE,DELETE ON privacyguard.* TO 'privacyguard'@'localhost';
    cd backend && python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
    pip install -r requirements.txt && python -m spacy download en_core_web_sm
    cp .env.example .env    # edit it
    flask --app app run
    # second terminal
    cd frontend && npm install && npm run dev

## API
POST /api/auth/register, /login, /logout; GET /api/auth/me
POST /api/scans/analyze (form: file, context=public|recruiter|limited|private)
GET /api/scans/{id}/results
POST /api/scans/{id}/redact (form: the original file, ids)
GET /api/history; DELETE /api/history/{id}
Cookie JWT; non-GET protected requests need X-CSRF-TOKEN.

## Limits
Originals are never retained, and documents are labelled generically so filenames cannot leak data.
Redaction covers TXT, DOCX and text PDFs. Check output by eye: text inside pictures, and DOCX comments or footnotes, are not scanned.

## Not built yet
Profile and account deletion, PDF report, dashboard cards and chart, full landing page and sidebar,
redaction preview, image/scanned-PDF redaction, date and risk filters, pagination, staged progress, automated tests.
=======
# git-update
>>>>>>> 5bb40251982dcb1f28d0937ee6970cec8d642b21

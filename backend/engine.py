import io, re, fitz, docx, pytesseract
from docx.oxml.ns import qn
from PIL import Image
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

nlp = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}).create_engine()
analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])

PATTERNS = [  # category, regex (group 1 if present), confidence
 ("Email", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", .95),
 ("Phone", r"(?<![\w])(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\w)", .75),
 ("PAN-like ID", r"\b[A-Z]{5}\d{4}[A-Z]\b", .8),
 ("Aadhaar-like ID", r"(?<!\d[ -])\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b(?![ -]?\d)", .6),
 ("Payment card", r"\b(?:\d[ -]?){12,18}\d\b", .85),
 ("Bank account", r"(?i)(?:account|a/c)(?: number| no\.?)?\s*[:#-]?\s*(\d{9,18})\b", .8),
 ("Date of birth", r"(?i)(?:dob|date of birth|born(?: on)?)\s*[:\-]?\s*(\d{1,2}[/. -](?:\d{1,2}|[A-Za-z]{3,9})[/. -]\d{2,4})", .9),
 ("Address", r"(?im)^\s*(?:residential |home )?address\s*[:\-]\s*(.+)$", .8),
 ("PIN code", r"(?i)(?:pin(?: ?code)?\s*[:\-]?\s*|[A-Za-z]+\s*-\s*)([1-9]\d{5})\b", .65),
]
SENS = {"Name": 10, "Organization": 5, "Location": 8, "PIN code": 12, "Email": 20, "Phone": 25, "Address": 40, "Date of birth": 35, "PAN-like ID": 60, "Aadhaar-like ID": 65, "Bank account": 65, "Payment card": 70}
CONTEXT = {"public": 1.3, "recruiter": 1.0, "limited": 0.85, "private": 0.6}
THRESHOLDS = [(30, "Low"), (60, "Medium"), (80, "High"), (100, "Critical")]
COMBOS = [({"Name", "Phone"}, 8), ({"Name", "Date of birth"}, 12), ({"Name", "Address", "Phone"}, 18)]
ADVICE = {"Email": "Use a professional contact email instead of your personal one.", "Phone": "Remove your personal number from publicly accessible documents.", "Address": "Replace the full address with a city or general area.", "Date of birth": "Remove your full date of birth unless it is required.", "Name": "Keep your name only if the reader needs to know who you are."}

def luhn(s):
    d = [int(c) for c in s if c.isdigit()][::-1]
    return (sum(d[::2]) + sum(sum(divmod(2*x, 10)) for x in d[1::2])) % 10 == 0

def ocr(data):
    return pytesseract.image_to_string(Image.open(io.BytesIO(data)))

def docx_paragraphs(d):
    roots = [d.element.body] + [part._element for s in d.sections for part in (s.header, s.footer) if not part.is_linked_to_previous]
    return [p for r in roots for p in r.iter(qn("w:p"))]

def extract(data, ext):
    scanned = False
    if ext == "pdf":
        with fitz.open(stream=data, filetype="pdf") as d:
            if d.needs_pass: raise ValueError("This PDF is password-protected.")
            pages = []
            for p in d:
                t = p.get_text()
                if not t.strip():
                    scanned = True
                    t = ocr(p.get_pixmap(dpi=200).tobytes("png"))
                pages.append(t)
            text = "\n".join(pages)
    elif ext == "docx":
        d = docx.Document(io.BytesIO(data))
        text = "\n".join("".join(t.text or "" for t in p.iter(qn("w:t"))) for p in docx_paragraphs(d))
    elif ext == "txt": text = data.decode("utf-8-sig")
    else: text = ocr(data)
    if not text.strip(): raise ValueError("No readable text was found.")
    return text, scanned

def detect(text):
    found = []
    for cat, rx, conf in PATTERNS:
        for m in re.finditer(rx, text):
            g = 1 if m.lastindex else 0
            if cat == "Payment card" and not luhn(m[g]): continue
            found.append((m.start(g), m.end(g), cat, conf))
    names = {"PERSON": "Name", "LOCATION": "Location", "ORGANIZATION": "Organization"}
    for r in analyzer.analyze(text=text, language="en", entities=list(names), score_threshold=.5):
        found.append((r.start, r.end, names[r.entity_type], r.score))
    out = []
    for s, e, cat, conf in sorted(found, key=lambda f: (-SENS[f[2]], -f[3])):
        if all(e <= o["start"] or s >= o["end"] for o in out):
            v = text[s:e]
            masked = (v[0] + "***") if cat in ("Name", "Location", "Organization", "Address") else "****" + v[-2:]
            out.append(dict(start=s, end=e, category=cat, confidence=round(conf, 2), masked=masked))
    return sorted(out, key=lambda f: f["start"])

def level(score): return next(name for top, name in THRESHOLDS if score <= top)

def analyze(findings, context):
    mult = CONTEXT[context]
    best = {}
    for f in findings:
        s = SENS[f["category"]]
        f["sensitivity"] = level(min(100, s * 1.3))
        f["risk"] = level(min(100, round(s * mult * (.5 + f["confidence"] / 2) * 1.2)))
        best[f["category"]] = max(best.get(f["category"], 0), s * (.5 + f["confidence"] / 2))
    values = sorted(best.values(), reverse=True)
    combos = [(sorted(c), pts) for c, pts in COMBOS if c <= set(best)]
    base = values[0] + .35 * sum(values[1:]) + max([p for _, p in combos], default=0) if values else 0
    score = min(100, round(base * mult))
    recs = [dict(category=c, priority=level(min(100, round(SENS[c] * mult * 1.2))), text=ADVICE.get(c, "Remove or fully redact this before sharing." if SENS[c] >= 60 else "Share this only if the recipient needs it.")) for c in sorted(best, key=lambda c: -SENS[c])]
    recs += [dict(category=None, priority="High", text=f"{', '.join(c)} together reveal more than any one alone. Remove what you can.") for c, _ in combos]
    return score, level(score), recs

def redact(data, ext, text, chosen):
    values = sorted({text[f["start"]:f["end"]] for f in chosen}, key=len, reverse=True)
    def scrub(s):
        for v in values: s = s.replace(v, "[REDACTED]")
        return s
    if ext == "txt":
        spans = sorted(((f["start"], f["end"]) for f in chosen), reverse=True)
        for s, e in spans: text = text[:s] + "[REDACTED]" + text[e:]
        out = scrub(text).encode()
    elif ext == "docx":
        d = docx.Document(io.BytesIO(data))
        for p in docx_paragraphs(d):
            nodes = list(p.iter(qn("w:t")))
            old = "".join(t.text or "" for t in nodes)
            if scrub(old) != old:
                nodes[0].text = scrub(old)
                for t in nodes[1:]: t.text = ""
        for rel in d.part.rels.values():
            if rel.is_external and any(v in rel.target_ref for v in values): rel._target = "about:blank"
        for a in ("author", "title", "subject", "keywords", "comments", "last_modified_by"): setattr(d.core_properties, a, "")
        buf = io.BytesIO(); d.save(buf); out = buf.getvalue()
    elif ext == "pdf":
        with fitz.open(stream=data, filetype="pdf") as d:
            for p in d:
                for link in p.get_links(): p.delete_link(link)
                for a in list(p.annots() or []): p.delete_annot(a)
                for w in list(p.widgets() or []): p.delete_widget(w)
                for v in values:
                    for line in v.splitlines():
                        for r in p.search_for(line): p.add_redact_annot(r, fill=(0, 0, 0))
                p.apply_redactions()
            d.set_metadata({}); d.del_xml_metadata(); d.set_toc([])
            out = d.tobytes(garbage=4, deflate=True)
    else: raise ValueError("Image redaction is not available yet.")
    after, scanned = extract(out, ext)
    if scanned or any(v in after for v in values): raise ValueError("Redaction could not be verified, so no file was produced.")
    return out

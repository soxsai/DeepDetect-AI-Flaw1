# Flaw 1: Unsafe File Upload and Model Deserialization (RCE)

**Case Study 8:** DeepDetect AI, Deepfake Forensics and Synthetic Media Authentication Platform
**Course:** TTTN3133 Secure Programming, Semester I 2026/2027
**Endpoint:** `POST /api/v1/models/upload`
**Topic:** C8 (Secure File Handling and Deserialization)
**Taxonomy:** Input Validation and Code Quality
**Mapping:** OWASP A08:2021 Software and Data Integrity Failures, A04:2021 Insecure Design; CWE-502, CWE-434

---

## 1. Vulnerability summary

| Item | Detail |
|---|---|
| Root cause | The endpoint saves any uploaded file under the client's filename in a public folder, then calls `pickle.loads()` on its contents |
| Why it is dangerous | A pickle can carry a `__reduce__()` call that runs as soon as it is deserialized, so an uploaded "model" can execute arbitrary code on the inference node |
| Impact | Remote Code Execution, full compromise of the inference node, theft of data and models |
| Missing controls | Authentication, authorization, extension allowlist, content validation, size limit, safe filename, safe storage location |

Code: [`vulnerable.py`](vulnerable.py)

### Vulnerable code (core)

```python
@app.route("/api/v1/models/upload", methods=["POST"])
def upload_model():
    f = request.files["model"]
    path = os.path.join(UPLOAD_DIR, f.filename)   # trusts client filename
    f.save(path)                                  # no extension/size/content checks
    with open(path, "rb") as fh:
        model = pickle.loads(fh.read())           # VULNERABLE: CWE-502
    MODEL_REGISTRY[f.filename] = model
    return jsonify({"status": "ok", "model": f.filename})
```

---

## 2. Fix summary

| Weakness | Mitigation in `secure.py` |
|---|---|
| `pickle.loads()` on untrusted data | Weights accepted only as **safetensors** (no code execution); model architecture is defined in server code |
| No file validation | Extension allowlist, header and structure validation, `MAX_CONTENT_LENGTH` limit |
| Client-controlled filename | Server-generated UUID filename, so path traversal has no effect |
| Files in public web folder | Stored outside the web root, quarantine then promote |
| No authentication or authorization | JWT required plus role check (`ml_engineer`, `admin`) |
| No integrity or audit trail | SHA-256 recorded, audit logging without raw user input |
| Verbose failures | Generic error messages to the client, details only in server logs |
| Runs as root | Run as a non-root user in a container (deployment guidance) |

Code: [`secure.py`](secure.py)

### Secure code (core)

```python
@app.route("/api/v1/models/upload", methods=["POST"])
@jwt_required()                                        # authentication
def upload_model():
    if get_jwt().get("role") not in ALLOWED_ROLES:     # authorization
        return jsonify(error="Forbidden"), 403

    f = request.files.get("model")
    if f is None or not f.filename:
        return jsonify(error="No file provided"), 400

    if not has_allowed_extension(f.filename):          # extension allowlist
        return jsonify(error="Unsupported file type"), 415

    model_id = uuid.uuid4().hex                        # server-generated name
    tmp_path = QUARANTINE_DIR / f"{model_id}.part"

    try:
        f.save(tmp_path)
        if not is_valid_safetensors(tmp_path):         # content validation
            tmp_path.unlink(missing_ok=True)
            return jsonify(error="Invalid model file"), 400

        digest = sha256_of(tmp_path)                   # integrity hash
        os.replace(tmp_path, MODEL_DIR / f"{model_id}.safetensors")
        return jsonify(model_id=model_id, sha256=digest), 201
    except Exception:
        log.exception("Model upload failed")           # detail only in server logs
        tmp_path.unlink(missing_ok=True)
        return jsonify(error="Upload failed"), 500
```

---

## 3. How to run

Requirements: Python 3.10+ and Windows PowerShell.

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### 3.1 Vulnerable app (port 5000)

```powershell
python vulnerable.py
```

In a second terminal, upload a harmless pickle:

```powershell
python -c "import pickle; pickle.dump({'model':'fake'}, open('fake.pkl','wb'))"
curl.exe -F "model=@fake.pkl" http://127.0.0.1:5000/api/v1/models/upload
```

Result: `{"model":"fake.pkl","status":"ok"}`. The server accepted an arbitrary file and unpickled it with no checks.

> Run the vulnerable app only on your own machine or in an isolated lab VM. It is bound to `127.0.0.1` on purpose.

### 3.2 Secure app (port 5001)

```powershell
$env:JWT_SECRET_KEY = "use-a-long-random-string-at-least-32-chars"
python secure.py
```

In a second terminal run the automated checks:

```powershell
.\tests\run_tests.ps1
```

---

## 4. Test results

| Test | Expected | Meaning |
|---|---|---|
| Upload without a JWT | `401` | Authentication enforced |
| Upload `.pkl` with valid JWT | `415 Unsupported file type` | Extension allowlist |
| Rename `.pkl` to `.safetensors` | `400 Invalid model file` | Content validation, not only the extension |
| Upload valid `.safetensors` | `201` with `model_id` and `sha256` | Legitimate use still works |

---

## 5. Evidence

| Screenshot | Shows |
|---|---|
| ![Vulnerable](evidence/01-vulnerable-accepts-pickle.png) | Vulnerable app accepting and unpickling an arbitrary upload |
| ![401](evidence/02-secure-401.png) | Request without JWT rejected |
| ![415](evidence/03-secure-415.png) | Pickle rejected by extension allowlist |
| ![400](evidence/04-secure-400.png) | Renamed pickle rejected by content validation |
| ![201](evidence/05-secure-201.png) | Valid safetensors model accepted |

---

## 6. Exploit demonstration

Describe the live demo here: what was uploaded to `vulnerable.py` in the isolated lab, what happened, and how the same attempt was blocked by `secure.py`.

---

## 7. References

- OWASP Top 10 2021, A08 Software and Data Integrity Failures
- CWE-502: Deserialization of Untrusted Data
- CWE-434: Unrestricted Upload of File with Dangerous Type
- Python documentation: `pickle` module security warning
- safetensors documentation

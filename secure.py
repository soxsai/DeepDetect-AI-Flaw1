import hashlib
import json
import logging
import os
import struct
import uuid
from pathlib import Path

from flask import Flask, request, jsonify
from flask_jwt_extended import (JWTManager, jwt_required, get_jwt,
                                get_jwt_identity, create_access_token)
from safetensors import safe_open

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = os.environ["JWT_SECRET_KEY"]
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024
JWTManager(app)

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("model_upload")

MODEL_DIR = Path(os.environ.get("MODEL_STORE", "./model_store")).resolve()
QUARANTINE_DIR = MODEL_DIR / "quarantine"
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXT = {".safetensors"}
MAX_HEADER_BYTES = 1_000_000
ALLOWED_ROLES = {"ml_engineer", "admin"}


def has_allowed_extension(filename):
    return Path(filename or "").suffix.lower() in ALLOWED_EXT


def is_valid_safetensors(path):
    size = path.stat().st_size
    try:
        with open(path, "rb") as fh:
            raw = fh.read(8)
            if len(raw) != 8:
                return False
            (header_len,) = struct.unpack("<Q", raw)
            if header_len == 0 or header_len > MAX_HEADER_BYTES or 8 + header_len > size:
                return False
            header = fh.read(header_len)
        if not header.startswith(b"{"):
            return False
        if not isinstance(json.loads(header), dict):
            return False
        with safe_open(str(path), framework="np") as f:
            list(f.keys())
        return True
    except Exception:
        return False


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


@app.route("/api/v1/models/upload", methods=["POST"])
@jwt_required()
def upload_model():
    if get_jwt().get("role") not in ALLOWED_ROLES:
        return jsonify(error="Forbidden"), 403

    f = request.files.get("model")
    if f is None or not f.filename:
        return jsonify(error="No file provided"), 400

    if not has_allowed_extension(f.filename):
        return jsonify(error="Unsupported file type"), 415

    model_id = uuid.uuid4().hex
    tmp_path = QUARANTINE_DIR / f"{model_id}.part"

    try:
        f.save(tmp_path)
        if not is_valid_safetensors(tmp_path):
            log.warning("Rejected model upload user=%s", get_jwt_identity())
            tmp_path.unlink(missing_ok=True)
            return jsonify(error="Invalid model file"), 400

        digest = sha256_of(tmp_path)
        final_path = MODEL_DIR / f"{model_id}.safetensors"
        os.replace(tmp_path, final_path)
        log.info("Model stored id=%s sha256=%s user=%s",
                 model_id, digest, get_jwt_identity())
        return jsonify(model_id=model_id, sha256=digest), 201
    except Exception:
        log.exception("Model upload failed")
        tmp_path.unlink(missing_ok=True)
        return jsonify(error="Upload failed"), 500


# DEMO ONLY: remove before final submission
@app.route("/demo/token")
def demo_token():
    return jsonify(token=create_access_token(
        identity="demo_user", additional_claims={"role": "ml_engineer"}))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)

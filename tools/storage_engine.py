import os
import uuid
import time
from typing import Dict, Any, Optional
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")

CATEGORIES = {
    "images": os.path.join(UPLOADS_DIR, "images"),
    "logs": os.path.join(UPLOADS_DIR, "logs"),
    "documents": os.path.join(UPLOADS_DIR, "documents"),
    "backups": os.path.join(UPLOADS_DIR, "backups")
}

# Ensure upload directories exist
for cat_path in CATEGORIES.values():
    os.makedirs(cat_path, exist_ok=True)

ALLOWED_EXTENSIONS = {
    "images": {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff"},
    "logs": {".log", ".txt", ".csv", ".json"},
    "documents": {".pdf", ".txt", ".doc", ".docx"},
    "backups": {".json", ".db", ".sql"}
}

MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB

def save_uploaded_file(file_storage, category: str = "images") -> Dict[str, Any]:
    if not file_storage or not file_storage.filename:
        return {"success": False, "error": "No file provided."}

    raw_filename = secure_filename(file_storage.filename)
    ext = os.path.splitext(raw_filename)[1].lower()

    cat_key = category if category in CATEGORIES else "images"
    allowed = ALLOWED_EXTENSIONS.get(cat_key, ALLOWED_EXTENSIONS["images"])

    if ext not in allowed:
        return {"success": False, "error": f"Invalid file extension '{ext}'. Allowed for {cat_key}: {', '.join(allowed)}"}

    # Check File Size
    file_storage.seek(0, os.SEEK_END)
    size_bytes = file_storage.tell()
    file_storage.seek(0)

    if size_bytes > MAX_FILE_SIZE_BYTES:
        return {"success": False, "error": f"File size ({round(size_bytes/(1024*1024), 2)} MB) exceeds 10 MB limit."}

    # Generate Unique Secure Filename
    unique_id = uuid.uuid4().hex[:12]
    clean_base = os.path.splitext(raw_filename)[0] or "file"
    unique_filename = f"{unique_id}_{clean_base}{ext}"

    target_dir = CATEGORIES[cat_key]
    target_path = os.path.join(target_dir, unique_filename)

    file_storage.save(target_path)

    relative_url = f"/uploads/{cat_key}/{unique_filename}"

    return {
        "success": True,
        "filename": unique_filename,
        "original_filename": raw_filename,
        "category": cat_key,
        "size_bytes": size_bytes,
        "size_mb": round(size_bytes / (1024 * 1024), 2),
        "filepath": target_path,
        "url": relative_url,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }

def delete_uploaded_file(category: str, filename: str) -> bool:
    if category in CATEGORIES:
        safe_name = secure_filename(filename)
        path = os.path.join(CATEGORIES[category], safe_name)
        if os.path.exists(path):
            os.remove(path)
            return True
    return False

# OPTIONAL CLOUD STORAGE HANDLER (AWS S3 / CLOUDFLARE R2 READY)
def upload_to_cloud_storage(local_path: str, destination_name: str) -> Dict[str, Any]:
    s3_bucket = os.environ.get("S3_BUCKET_NAME")
    if not s3_bucket:
        return {"success": True, "provider": "Local Storage", "url": local_path}

    # S3 Integration Hook
    try:
        import boto3
        s3_client = boto3.client("s3")
        s3_client.upload_file(local_path, s3_bucket, destination_name)
        cloud_url = f"https://{s3_bucket}.s3.amazonaws.com/{destination_name}"
        return {"success": True, "provider": "AWS S3", "url": cloud_url}
    except Exception as e:
        return {"success": False, "provider": "AWS S3", "error": str(e), "fallback_url": local_path}

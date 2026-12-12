"""Secure private file storage and validation helpers."""

from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import uuid

from fastapi import HTTPException, UploadFile, status

from app.config import get_settings

CHUNK_SIZE = 64 * 1024  # 64 KB

# Safe file extension allowlist mapped to (canonical_mime, accepted_client_mimes).
# Active/executable/scriptable formats (.exe, .html, .svg, .js, .sh, etc.)
# are intentionally excluded.
ALLOWED_FILE_TYPES: dict[str, tuple[str, ...]] = {
    ".pdf": ("application/pdf",),
    ".txt": ("text/plain",),
    ".md": ("text/markdown", "text/plain"),
    ".csv": ("text/csv", "text/plain", "application/vnd.ms-excel"),
    ".json": ("application/json", "text/plain"),
    ".png": ("image/png",),
    ".jpg": ("image/jpeg",),
    ".jpeg": ("image/jpeg",),
    ".webp": ("image/webp",),
    ".docx": (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    ".xlsx": (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
}

_TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json"}
_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._ -]+")


@dataclass(frozen=True)
class StoredFileResult:
    """Internal metadata for a newly stored file (never expose file_path in API)."""

    original_filename: str
    stored_filename: str
    file_path: str
    content_type: str
    file_size: int
    file_sha256: str


def get_storage_root() -> Path:
    """Resolve and ensure the private storage directory exists outside frontend/."""
    settings = get_settings()
    backend_dir = Path(__file__).resolve().parents[2]
    project_root = backend_dir.parent
    frontend_dir = (project_root / "frontend").resolve()

    configured = Path(settings.private_storage_dir)
    storage_root = (
        configured.resolve()
        if configured.is_absolute()
        else (backend_dir / configured).resolve()
    )

    if storage_root == frontend_dir or storage_root.is_relative_to(frontend_dir):
        raise RuntimeError(
            "PRIVATE_STORAGE_DIR must not be located inside the frontend directory."
        )

    storage_root.mkdir(parents=True, exist_ok=True)
    return storage_root


def sanitize_original_filename(raw_filename: str | None) -> str:
    """Strip paths and unsafe characters from a user-supplied filename."""
    if not raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A valid filename is required.",
        )

    # Extract only the final path segment regardless of client OS separators.
    base_name = PureWindowsPath(raw_filename).name
    base_name = PurePosixPath(base_name).name
    base_name = base_name.replace("\x00", "").strip().strip(".")

    if not base_name or base_name in {".", ".."}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename.",
        )

    cleaned = _UNSAFE_FILENAME_CHARS.sub("_", base_name).strip()
    while ".." in cleaned:
        cleaned = cleaned.replace("..", ".")

    path_obj = Path(cleaned)
    ext = path_obj.suffix.lower()
    stem = path_obj.stem.strip(". ")

    if not stem or not ext:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename must include a valid name and file extension.",
        )

    max_stem_len = 255 - len(ext)
    safe_name = f"{stem[:max_stem_len]}{ext}"
    return safe_name


def validate_file_type_and_signature(
    extension: str,
    client_content_type: str | None,
    sample_bytes: bytes,
) -> str:
    """Verify extension allowlist, client MIME, and file magic bytes."""
    ext = extension.lower()
    if ext not in ALLOWED_FILE_TYPES:
        allowed_list = ", ".join(sorted(ALLOWED_FILE_TYPES.keys()))
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported file type '{ext}'. Allowed types: {allowed_list}",
        )

    canonical_mime = ALLOWED_FILE_TYPES[ext][0]
    accepted_mimes = set(ALLOWED_FILE_TYPES[ext]) | {"application/octet-stream", ""}
    normalized_client_mime = (client_content_type or "").split(";")[0].strip().lower()

    if normalized_client_mime and normalized_client_mime not in accepted_mimes:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File Content-Type does not match the file extension.",
        )

    if not _matches_signature(ext, sample_bytes):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File content does not match the declared file type.",
        )

    return canonical_mime


def _matches_signature(ext: str, sample: bytes) -> bool:
    """Check leading magic bytes (or valid UTF-8 text) for supported extensions."""
    if ext == ".pdf":
        return sample.startswith(b"%PDF-")
    if ext == ".png":
        return sample.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {".jpg", ".jpeg"}:
        return sample.startswith(b"\xff\xd8\xff")
    if ext == ".webp":
        return len(sample) >= 12 and sample[:4] == b"RIFF" and sample[8:12] == b"WEBP"
    if ext in {".docx", ".xlsx"}:
        return sample.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if ext in _TEXT_EXTENSIONS:
        if b"\x00" in sample:
            return False
        try:
            # Trim up to 3 trailing bytes in case the sample cut a multi-byte UTF-8 char.
            for trim in range(4):
                candidate = sample[: len(sample) - trim] if trim else sample
                try:
                    candidate.decode("utf-8")
                    return True
                except UnicodeDecodeError:
                    continue
            return False
        except Exception:
            return False
    return False


def resolve_safe_storage_path(storage_root: Path, stored_filename: str) -> Path:
    """Resolve stored_filename inside storage_root and block path traversal."""
    if (
        not stored_filename
        or "\x00" in stored_filename
        or "/" in stored_filename
        or "\\" in stored_filename
        or ".." in stored_filename
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid storage filename.",
        )

    root_resolved = storage_root.resolve()
    candidate = (root_resolved / stored_filename).resolve()
    if not candidate.is_relative_to(root_resolved) or candidate == root_resolved:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid storage path.",
        )
    return candidate


def save_uploaded_file(upload_file: UploadFile) -> StoredFileResult:
    """Validate and stream an uploaded file into private server-generated storage."""
    settings = get_settings()
    safe_original_name = sanitize_original_filename(upload_file.filename)
    ext = Path(safe_original_name).suffix.lower()

    if ext not in ALLOWED_FILE_TYPES:
        allowed_list = ", ".join(sorted(ALLOWED_FILE_TYPES.keys()))
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported file type '{ext}'. Allowed types: {allowed_list}",
        )

    storage_root = get_storage_root()
    stored_filename = f"{uuid.uuid4().hex}{ext}"
    target_path = resolve_safe_storage_path(storage_root, stored_filename)

    total_size = 0
    header_sample = bytearray()
    hasher = hashlib.sha256()

    try:
        upload_file.file.seek(0)
        with target_path.open("wb") as out_file:
            while True:
                chunk = upload_file.file.read(CHUNK_SIZE)
                if not chunk:
                    break

                total_size += len(chunk)
                if total_size > settings.max_upload_size_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=(
                            "File exceeds maximum allowed size of "
                            f"{settings.max_upload_size_bytes} bytes."
                        ),
                    )

                if len(header_sample) < 4096:
                    needed = 4096 - len(header_sample)
                    header_sample.extend(chunk[:needed])

                hasher.update(chunk)
                out_file.write(chunk)

        if total_size == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file cannot be empty.",
            )

        canonical_mime = validate_file_type_and_signature(
            extension=ext,
            client_content_type=upload_file.content_type,
            sample_bytes=bytes(header_sample),
        )
    except Exception:
        if target_path.exists():
            target_path.unlink(missing_ok=True)
        raise

    return StoredFileResult(
        original_filename=safe_original_name,
        stored_filename=stored_filename,
        file_path=str(target_path),
        content_type=canonical_mime,
        file_size=total_size,
        file_sha256=hasher.hexdigest(),
    )


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest for a stored private file by streaming chunks."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as infile:
        while True:
            chunk = infile.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def delete_stored_file(stored_filename: str) -> None:
    """Safely remove a stored file from private storage."""
    storage_root = get_storage_root()
    target_path = resolve_safe_storage_path(storage_root, stored_filename)
    if target_path.exists() and target_path.is_file():
        target_path.unlink()

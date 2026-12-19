import asyncio
from abc import ABC, abstractmethod
from io import BytesIO
from pathlib import Path
from typing import Any

import boto3  # type: ignore[import-untyped]
from PIL import Image, ImageOps, UnidentifiedImageError

from app.core.config import settings
from app.core.exceptions import BusinessError

_FORMAT_INFO: dict[str, tuple[str, str]] = {
    "JPEG": ("jpg", "image/jpeg"),
    "PNG": ("png", "image/png"),
    "WEBP": ("webp", "image/webp"),
}


class StorageBackend(ABC):
    """Abstract interface for storing uploaded shop images."""

    @abstractmethod
    async def put_bytes(self, *, key: str, content: bytes, content_type: str) -> str:
        """Persist bytes under ``key`` and return the public URL."""


class LocalStorage(StorageBackend):
    """Local filesystem storage served via FastAPI StaticFiles."""

    def __init__(
        self,
        *,
        base_dir: str | Path | None = None,
        mount_path: str | None = None,
        public_base_url: str | None = None,
    ) -> None:
        self._base_dir = Path(base_dir or settings.UPLOAD_LOCAL_DIR).resolve()
        self._mount_path = (mount_path or settings.UPLOAD_LOCAL_MOUNT_PATH).rstrip("/")
        self._public_base_url = (
            public_base_url
            if public_base_url is not None
            else settings.UPLOAD_PUBLIC_BASE_URL
        ).rstrip("/")

    async def put_bytes(self, *, key: str, content: bytes, content_type: str) -> str:
        self._base_dir.mkdir(parents=True, exist_ok=True)
        target = (self._base_dir / key).resolve()
        if not target.is_relative_to(self._base_dir):
            raise ValueError("Invalid storage key")
        target.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(target.write_bytes, content)
        return f"{self._public_base_url}{self._mount_path}/{key}"


class S3Storage(StorageBackend):
    """S3-compatible object storage backend."""

    def __init__(
        self,
        *,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        region: str,
        public_base_url: str,
        endpoint_url: str | None = None,
    ) -> None:
        if not bucket.strip() or not access_key_id.strip() or not secret_access_key.strip():
            raise RuntimeError(
                "S3 storage requires S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY"
            )
        if not public_base_url.strip():
            raise RuntimeError("S3 storage requires UPLOAD_PUBLIC_BASE_URL")
        self._bucket = bucket
        self._public_base_url = public_base_url.rstrip("/")
        self._client: Any = boto3.client(
            "s3",
            endpoint_url=endpoint_url or None,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            region_name=region,
        )

    async def put_bytes(self, *, key: str, content: bytes, content_type: str) -> str:
        await asyncio.to_thread(
            self._client.put_object,
            Bucket=self._bucket,
            Key=key,
            Body=content,
            ContentType=content_type,
        )
        return f"{self._public_base_url}/{key}"


def get_storage() -> StorageBackend:
    """Instantiate the configured image storage backend."""
    backend = settings.STORAGE_BACKEND.strip().lower()
    if backend == "local":
        return LocalStorage()
    if backend == "s3":
        return S3Storage(
            bucket=settings.S3_BUCKET,
            access_key_id=settings.S3_ACCESS_KEY_ID,
            secret_access_key=settings.S3_SECRET_ACCESS_KEY,
            region=settings.S3_REGION,
            public_base_url=settings.UPLOAD_PUBLIC_BASE_URL,
            endpoint_url=settings.S3_ENDPOINT_URL or None,
        )
    raise RuntimeError(f"Unsupported STORAGE_BACKEND configured: {settings.STORAGE_BACKEND!r}")


def process_shop_image(
    raw: bytes,
    *,
    max_bytes: int | None = None,
    max_dimension: int | None = None,
) -> tuple[bytes, str, str]:
    """Validate, strip EXIF, resize, and re-encode a shop image.

    Returns ``(processed_bytes, file_extension, content_type)``.
    """
    limit_bytes = max_bytes if max_bytes is not None else settings.UPLOAD_MAX_BYTES
    limit_dim = max_dimension if max_dimension is not None else settings.UPLOAD_MAX_DIMENSION_PX

    if not raw:
        raise BusinessError(
            status_code=400,
            code="INVALID_IMAGE",
            detail="Uploaded file is empty",
        )
    if len(raw) > limit_bytes:
        raise BusinessError(
            status_code=413,
            code="FILE_TOO_LARGE",
            detail=f"Image size exceeds maximum allowed {limit_bytes} bytes",
        )

    try:
        with Image.open(BytesIO(raw)) as probe:
            fmt = (probe.format or "").upper()
            probe.verify()
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise BusinessError(
            status_code=400,
            code="INVALID_IMAGE_TYPE",
            detail="Invalid or unsupported image file",
        ) from exc

    if fmt not in _FORMAT_INFO:
        raise BusinessError(
            status_code=400,
            code="INVALID_IMAGE_TYPE",
            detail="Only JPEG, PNG, and WebP images are allowed",
        )

    ext, content_type = _FORMAT_INFO[fmt]
    with Image.open(BytesIO(raw)) as src:
        transposed = ImageOps.exif_transpose(src)
        transposed.thumbnail((limit_dim, limit_dim), Image.Resampling.LANCZOS)

        out = BytesIO()
        if fmt == "JPEG":
            if transposed.mode not in ("RGB", "L"):
                transposed = transposed.convert("RGB")
            transposed.save(out, format="JPEG", quality=85, optimize=True)
        elif fmt == "PNG":
            if transposed.mode not in ("RGB", "RGBA", "L", "LA"):
                transposed = transposed.convert("RGBA")
            transposed.save(out, format="PNG", optimize=True)
        else:
            if transposed.mode not in ("RGB", "RGBA"):
                transposed = transposed.convert("RGBA")
            transposed.save(out, format="WEBP", quality=85)

    return out.getvalue(), ext, content_type

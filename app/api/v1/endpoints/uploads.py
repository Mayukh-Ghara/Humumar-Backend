import uuid
from typing import Annotated

from fastapi import APIRouter, File, Header, Request, UploadFile

from app.api.deps import MerchantRegRedisDep, StorageDep
from app.schemas.merchant_registration import ShopImageUploadResponse
from app.services.storage import process_shop_image

router = APIRouter(prefix="/uploads", tags=["uploads"])


@router.post("/shop-image", response_model=ShopImageUploadResponse)
async def upload_shop_image(
    request: Request,
    reg_redis: MerchantRegRedisDep,
    storage: StorageDep,
    file: Annotated[UploadFile, File(...)],
    x_mobile_proof_token: Annotated[str | None, Header(alias="X-Mobile-Proof-Token")] = None,
) -> ShopImageUploadResponse:
    """Validate, strip EXIF, resize, and store a shop image for a verified mobile."""
    token_hash, ttl_seconds = await reg_redis.require_valid_proof_for_upload(
        x_mobile_proof_token
    )
    client_ip = request.client.host if request.client is not None else None
    await reg_redis.check_upload_ip_limit(client_ip)
    await reg_redis.reserve_upload_slot(token_hash=token_hash, ttl_seconds=ttl_seconds)

    try:
        raw = await file.read()
        processed_bytes, ext, content_type = process_shop_image(raw)
        key = f"shop-images/{uuid.uuid4().hex}.{ext}"
        url = await storage.put_bytes(key=key, content=processed_bytes, content_type=content_type)
    except Exception:
        await reg_redis.release_upload_slot(token_hash=token_hash)
        raise

    await reg_redis.record_uploaded_url(
        token_hash=token_hash,
        url=url,
        ttl_seconds=ttl_seconds,
    )
    return ShopImageUploadResponse(url=url)

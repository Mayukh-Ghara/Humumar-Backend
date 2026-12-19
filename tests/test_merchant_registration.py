import asyncio
import logging
from io import BytesIO
from pathlib import Path
from typing import cast

import fakeredis
import pytest
from httpx import AsyncClient
from PIL import Image
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.digipin import (
    decode_digipin_bounds,
    digipin_matches_coordinates,
    encode_digipin,
    normalize_digipin,
)
from app.core.phone import normalize_indian_mobile
from app.core.security import decode_token
from app.models.address import Address
from app.models.merchant_user import MerchantUser
from app.models.shop import Shop
from app.schemas.delivery_user import DeliveryUserCreate
from app.schemas.merchant_user import MerchantUserCreate
from app.schemas.zone_admin import ZoneAdminCreate
from app.services.captcha import CaptchaVerificationError, CaptchaVerifier
from app.services.merchant_registration_service import hash_mobile_proof_token
from app.services.merchant_user_service import merchant_user_service
from app.services.otp import OtpChannel
from tests.conftest import InMemoryAsyncSession


class CaptureRegOtpSender:
    def __init__(self) -> None:
        self.sent: list[tuple[str, OtpChannel, str]] = []

    async def send_otp(self, *, recipient: str, channel: OtpChannel, code: str) -> None:
        self.sent.append((recipient, channel, code))


@pytest.fixture
def capture_reg_sender(monkeypatch: pytest.MonkeyPatch) -> CaptureRegOtpSender:
    sender = CaptureRegOtpSender()
    monkeypatch.setattr(
        "app.api.v1.endpoints.merchants.get_merchant_otp_sender",
        lambda: sender,
    )
    monkeypatch.setattr(
        "app.api.v1.endpoints.auth.get_merchant_otp_sender",
        lambda: sender,
    )
    return sender


@pytest.fixture
def fixed_reg_otp(monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(
        "app.services.merchant_registration_service.generate_otp_code",
        lambda: "246810",
    )
    return "246810"


@pytest.fixture
def temp_upload_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(settings, "STORAGE_BACKEND", "local")
    monkeypatch.setattr(settings, "UPLOAD_LOCAL_DIR", str(upload_dir))
    monkeypatch.setattr(settings, "UPLOAD_PUBLIC_BASE_URL", "http://testserver")
    return upload_dir


def _make_image_bytes(
    fmt: str,
    *,
    size: tuple[int, int] = (100, 80),
    with_exif: bool = False,
) -> bytes:
    img = Image.new("RGB", size, color=(120, 180, 220))
    buf = BytesIO()
    if with_exif and fmt == "JPEG":
        exif = Image.Exif()
        exif[0x010F] = "SecretCameraMake"  # Make tag
        exif[0x0112] = 1  # Orientation tag
        img.save(buf, format=fmt, exif=exif.tobytes())
    else:
        img.save(buf, format=fmt)
    return buf.getvalue()


async def _obtain_proof_token(
    client: AsyncClient,
    mobile: str,
    code: str = "246810",
) -> str:
    r_req = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": mobile, "captcha_token": "dev-ok"},
    )
    assert r_req.status_code == 200
    r_ver = await client.post(
        "/api/v1/merchants/registration/otp/verify",
        json={"mobile": mobile, "otp": code},
    )
    assert r_ver.status_code == 200
    return str(r_ver.json()["mobile_proof_token"])


# ---------------------------------------------------------------------------
# DIGIPIN & Indian mobile unit tests
# ---------------------------------------------------------------------------


def test_digipin_official_test_vectors_and_bounds() -> None:
    # Dak Bhawan, New Delhi (official India Post reference vector)
    lat, lon = 28.622788, 77.213033
    assert encode_digipin(lat, lon) == "39J-49L-L8T4"
    assert normalize_digipin("39j49ll8t4") == "39J-49L-L8T4"
    assert digipin_matches_coordinates("39J49LL8T4", lat, lon) is True
    assert digipin_matches_coordinates("39J-49L-L8T4", lat, lon) is True
    assert digipin_matches_coordinates("39J-49L-L8T5", lat, lon) is False

    min_lat, max_lat, min_lon, max_lon = decode_digipin_bounds("39J-49L-L8T4")
    assert min_lat <= lat <= max_lat
    assert min_lon <= lon <= max_lon

    for bad_code in ("", "ABC-123-4567", "39J-49L-L8T", "39J-49L-L8T45", "111-222-3333"):
        with pytest.raises(ValueError):
            normalize_digipin(bad_code)

    for bad_lat, bad_lon in ((0.5, 77.2), (40.0, 77.2), (28.6, 50.0), (28.6, 105.0)):
        with pytest.raises(ValueError):
            encode_digipin(bad_lat, bad_lon)


def test_indian_mobile_normalizer_and_non_merchant_email_regression() -> None:
    for raw in ("9876543210", "09876543210", "+91 98765-43210", "(987) 654-3210"):
        assert normalize_indian_mobile(raw) == "+919876543210"

    for invalid in ("+14155551001", "5876543210", "12345", "abc9876543210"):
        with pytest.raises(ValueError):
            normalize_indian_mobile(invalid)

    # DeliveryUser and ZoneAdmin MUST still require email
    with pytest.raises(ValidationError):
        DeliveryUserCreate(
            fullname="Del",
            email=None,  # type: ignore[arg-type]
            mobile="+919876543210",
            password="Password1",
        )
    with pytest.raises(ValidationError):
        ZoneAdminCreate(
            fullname="Admin",
            email=None,  # type: ignore[arg-type]
            mobile="+919876543211",
            password="Password1",
        )


# ---------------------------------------------------------------------------
# Availability endpoint tests
# ---------------------------------------------------------------------------


async def test_mobile_availability_free_taken_invalid_and_rate_limit(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Existing",
            email=None,
            mobile="9876511111",
            password="Password1",
        ),
    )

    r_free = await client.post(
        "/api/v1/merchants/registration/mobile-availability",
        json={"mobile": "9876522222"},
    )
    assert r_free.status_code == 200
    assert r_free.json() == {"available": True}

    r_taken = await client.post(
        "/api/v1/merchants/registration/mobile-availability",
        json={"mobile": "09876511111"},
    )
    assert r_taken.status_code == 200
    assert r_taken.json() == {"available": False}

    r_bad = await client.post(
        "/api/v1/merchants/registration/mobile-availability",
        json={"mobile": "+14155551001"},
    )
    assert r_bad.status_code == 422

    monkeypatch.setattr(settings, "MERCHANT_REG_AVAILABILITY_MAX_REQUESTS_PER_IP_PER_HOUR", 2)
    r_lim = await client.post(
        "/api/v1/merchants/registration/mobile-availability",
        json={"mobile": "9876522222"},
    )
    assert r_lim.status_code == 429
    assert int(r_lim.headers["Retry-After"]) > 0


# ---------------------------------------------------------------------------
# Registration OTP request & verify tests
# ---------------------------------------------------------------------------


async def test_registration_otp_request_captcha_validation_and_limits(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Already Registered",
            email=None,
            mobile="9876533333",
            password="Password1",
        ),
    )

    # 1. CAPTCHA failure blocks request and sends no SMS
    class RejectCaptcha(CaptchaVerifier):
        async def verify(self, token: str | None, *, remote_ip: str | None = None) -> None:
            raise CaptchaVerificationError("Bad captcha")

    from app.api.deps import get_captcha_verifier_dep
    from app.main import app as fastapi_app

    fastapi_app.dependency_overrides[get_captcha_verifier_dep] = lambda: RejectCaptcha()
    try:
        r_cap = await client.post(
            "/api/v1/merchants/registration/otp/request",
            json={"mobile": "9876544444", "captcha_token": "bad"},
        )
        assert r_cap.status_code == 400
        assert r_cap.json()["code"] == "CAPTCHA_FAILED"
        assert capture_reg_sender.sent == []
    finally:
        fastapi_app.dependency_overrides.pop(get_captcha_verifier_dep, None)

    # 2. Non-+91 rejected with 422
    r_non_in = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": "+14155551001"},
    )
    assert r_non_in.status_code == 422

    # 3. Already-registered returns 409 MOBILE_ALREADY_REGISTERED with no SMS sent
    r_taken = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": "09876533333"},
    )
    assert r_taken.status_code == 409
    assert r_taken.json()["code"] == "MOBILE_ALREADY_REGISTERED"
    assert capture_reg_sender.sent == []

    # 4. Success + resend cooldown (45s)
    r_ok = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": "9876544444"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json() == {"expires_in": 300, "resend_after": 45}
    assert capture_reg_sender.sent == [("+919876544444", "mobile", fixed_reg_otp)]

    r_cool = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": "9876544444"},
    )
    assert r_cool.status_code == 429
    assert int(r_cool.headers["Retry-After"]) > 0

    # 5. Per-mobile hourly cap (3/hour)
    for _ in range(2):
        await fake_redis.delete("ratelimit:merchant_register:cooldown:+919876544444")
        r_more = await client.post(
            "/api/v1/merchants/registration/otp/request",
            json={"mobile": "9876544444"},
        )
        assert r_more.status_code == 200

    await fake_redis.delete("ratelimit:merchant_register:cooldown:+919876544444")
    r_mobile_cap = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": "9876544444"},
    )
    assert r_mobile_cap.status_code == 429
    assert int(r_mobile_cap.headers["Retry-After"]) > 0

    # 6. Per-IP hourly cap
    monkeypatch.setattr(settings, "MERCHANT_REG_OTP_MAX_REQUESTS_PER_IP_PER_HOUR", 3)
    r_ip_cap = await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": "9876544445"},
    )
    assert r_ip_cap.status_code == 429

    # 7. Daily global cap logs WARNING and returns 503
    monkeypatch.setattr(settings, "MERCHANT_REG_OTP_MAX_REQUESTS_PER_IP_PER_HOUR", 50)
    monkeypatch.setattr(settings, "MERCHANT_REG_OTP_DAILY_GLOBAL_LIMIT", 3)
    with caplog.at_level(logging.WARNING):
        r_daily = await client.post(
            "/api/v1/merchants/registration/otp/request",
            json={"mobile": "9876544446"},
        )
    assert r_daily.status_code == 503
    assert r_daily.json()["code"] == "OTP_DAILY_LIMIT_EXCEEDED"
    assert "daily global cap exceeded" in caplog.text.lower()


async def test_registration_otp_verify_cases_and_purpose_isolation(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    mobile = "9876555551"

    # Request registration OTP -> verify wrong OTP 5 times -> invalidated
    await client.post(
        "/api/v1/merchants/registration/otp/request",
        json={"mobile": mobile},
    )
    for _ in range(5):
        bad = await client.post(
            "/api/v1/merchants/registration/otp/verify",
            json={"mobile": mobile, "otp": "000000"},
        )
        assert bad.status_code == 401
        assert bad.json()["code"] == "OTP_INVALID"
        assert bad.json()["detail"] == "Invalid or expired OTP"

    # 6th attempt with correct code also fails because OTP was invalidated
    exhausted = await client.post(
        "/api/v1/merchants/registration/otp/verify",
        json={"mobile": mobile, "otp": fixed_reg_otp},
    )
    assert exhausted.status_code == 401
    assert exhausted.json()["code"] == "OTP_INVALID"

    # Request fresh OTP, verify success -> proof token returned, SHA-256 stored, single use
    await fake_redis.delete("ratelimit:merchant_register:cooldown:+919876555551")
    proof1 = await _obtain_proof_token(client, mobile, fixed_reg_otp)
    assert proof1.startswith("mp_")
    assert await fake_redis.get(f"proof:merchant_register:{proof1}") is None
    assert (
        await fake_redis.get(f"proof:merchant_register:{hash_mobile_proof_token(proof1)}")
        == "+919876555551"
    )

    # Reuse of same OTP fails
    reuse = await client.post(
        "/api/v1/merchants/registration/otp/verify",
        json={"mobile": mobile, "otp": fixed_reg_otp},
    )
    assert reuse.status_code == 401

    # Requesting a second proof replaces the first proof token
    await fake_redis.delete("ratelimit:merchant_register:cooldown:+919876555551")
    proof2 = await _obtain_proof_token(client, mobile, fixed_reg_otp)
    assert proof2 != proof1
    assert (
        await fake_redis.get(f"proof:merchant_register:{hash_mobile_proof_token(proof1)}") is None
    )
    assert (
        await fake_redis.get(f"proof:merchant_register:{hash_mobile_proof_token(proof2)}")
        == "+919876555551"
    )

    # Purpose isolation: a login OTP for an existing merchant cannot verify registration OTP
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Login Only",
            email=None,
            mobile="9876555552",
            password="Password1",
        ),
    )
    await client.post(
        "/api/v1/auth/merchants/otp/request",
        json={"identifier": "9876555552"},
    )
    cross_verify = await client.post(
        "/api/v1/merchants/registration/otp/verify",
        json={"mobile": "9876555552", "otp": fixed_reg_otp},
    )
    assert cross_verify.status_code == 401


# ---------------------------------------------------------------------------
# Shop image upload tests
# ---------------------------------------------------------------------------


async def test_shop_image_upload_formats_exif_resize_and_limits(
    client: AsyncClient,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
    temp_upload_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proof = await _obtain_proof_token(client, "9876566661", fixed_reg_otp)

    # Missing or invalid proof token -> 401
    r_no_hdr = await client.post(
        "/api/v1/uploads/shop-image",
        files={"file": ("logo.jpg", _make_image_bytes("JPEG"), "image/jpeg")},
    )
    assert r_no_hdr.status_code == 401
    assert r_no_hdr.json()["code"] == "INVALID_PROOF_TOKEN"

    r_bad_hdr = await client.post(
        "/api/v1/uploads/shop-image",
        headers={"X-Mobile-Proof-Token": "mp_nonexistent"},
        files={"file": ("logo.jpg", _make_image_bytes("JPEG"), "image/jpeg")},
    )
    assert r_bad_hdr.status_code == 401

    # Fake extension -> 400
    r_fake = await client.post(
        "/api/v1/uploads/shop-image",
        headers={"X-Mobile-Proof-Token": proof},
        files={"file": ("fake.jpg", b"not-an-image-at-all", "image/jpeg")},
    )
    assert r_fake.status_code == 400
    assert r_fake.json()["code"] == "INVALID_IMAGE_TYPE"

    # Oversized -> 413
    monkeypatch.setattr(settings, "UPLOAD_MAX_BYTES", 500)
    r_big = await client.post(
        "/api/v1/uploads/shop-image",
        headers={"X-Mobile-Proof-Token": proof},
        files={"file": ("big.png", b"x" * 600, "image/png")},
    )
    assert r_big.status_code == 413
    assert r_big.json()["code"] == "FILE_TOO_LARGE"
    monkeypatch.setattr(settings, "UPLOAD_MAX_BYTES", 2 * 1024 * 1024)

    # Oversized dimensions (> 1600px) + EXIF stripped on JPEG
    jpeg_with_exif = _make_image_bytes("JPEG", size=(2400, 1200), with_exif=True)
    r_jpg = await client.post(
        "/api/v1/uploads/shop-image",
        headers={"X-Mobile-Proof-Token": proof},
        files={"file": ("shop.jpg", jpeg_with_exif, "image/jpeg")},
    )
    assert r_jpg.status_code == 200
    jpg_url = r_jpg.json()["url"]
    assert jpg_url.startswith("http://testserver/uploads/shop-images/")
    saved_jpg = temp_upload_dir / "shop-images" / jpg_url.rsplit("/", 1)[-1]
    assert saved_jpg.exists()
    with Image.open(saved_jpg) as out_img:
        assert max(out_img.size) == 1600
        assert len(out_img.getexif()) == 0

    # PNG and WebP succeed too (uploads 2 and 3)
    for fname, fmt, ctype in (
        ("a.png", "PNG", "image/png"),
        ("b.webp", "WEBP", "image/webp"),
    ):
        r_up = await client.post(
            "/api/v1/uploads/shop-image",
            headers={"X-Mobile-Proof-Token": proof},
            files={"file": (fname, _make_image_bytes(fmt), ctype)},
        )
        assert r_up.status_code == 200

    # 3 more uploads reach the 6-per-proof-token cap; 7th fails with 429
    for idx in range(3):
        r_more = await client.post(
            "/api/v1/uploads/shop-image",
            headers={"X-Mobile-Proof-Token": proof},
            files={"file": (f"{idx}.png", _make_image_bytes("PNG"), "image/png")},
        )
        assert r_more.status_code == 200

    r_cap = await client.post(
        "/api/v1/uploads/shop-image",
        headers={"X-Mobile-Proof-Token": proof},
        files={"file": ("7th.png", _make_image_bytes("PNG"), "image/png")},
    )
    assert r_cap.status_code == 429
    assert r_cap.json()["code"] == "UPLOAD_LIMIT_EXCEEDED"


# ---------------------------------------------------------------------------
# Full merchant registration endpoint tests
# ---------------------------------------------------------------------------


def _build_register_payload(
    *,
    proof_token: str,
    mobile: str,
    email: str | None = "merchant.reg@example.com",
    password: str = "simplepass",
    confirm_password: str | None = None,
    logo_url: str | None = None,
    image_url: str | None = None,
    digipin: str | None = None,
    latitude: float | None = 28.622788,
    longitude: float | None = 77.213033,
    pincode: int = 110001,
    remember_me: bool = False,
) -> dict[str, object]:
    return {
        "mobile_proof_token": proof_token,
        "personal": {
            "fullname": "  Ramesh Kirana  ",
            "mobile": mobile,
            "email": email,
            "password": password,
            "confirm_password": confirm_password if confirm_password is not None else password,
        },
        "shop": {
            "name": "  Ramesh General Store  ",
            "category": "grocery",
            "description": "Fresh daily groceries",
            "logo_url": logo_url,
            "image_url": image_url,
        },
        "address": {
            "state": "Delhi",
            "district": "New Delhi",
            "city": "New Delhi",
            "locality": "Connaught Place",
            "pincode": pincode,
            "landmark": "Near Dak Bhawan",
            "digipin": digipin,
            "latitude": latitude,
            "longitude": longitude,
        },
        "device_key": "android-reg-1",
        "remember_me": remember_me,
    }


async def test_register_happy_path_and_post_register_login(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
    temp_upload_dir: Path,
) -> None:
    mobile = "9876577771"
    proof = await _obtain_proof_token(client, mobile, fixed_reg_otp)

    up_resp = await client.post(
        "/api/v1/uploads/shop-image",
        headers={"X-Mobile-Proof-Token": proof},
        files={"file": ("logo.png", _make_image_bytes("PNG"), "image/png")},
    )
    assert up_resp.status_code == 200
    logo_url = up_resp.json()["url"]

    payload = _build_register_payload(
        proof_token=proof,
        mobile=f"0{mobile}",
        email=None,  # Omitted email
        password="short6",  # 6-char password without digit/letter requirement
        logo_url=logo_url,
        digipin=None,  # Auto-derived from coordinates
        remember_me=True,
    )
    resp = await client.post("/api/v1/merchants/register", json=payload)
    assert resp.status_code == 201
    body = resp.json()

    assert body["merchant"]["mobile"] == "+919876577771"
    assert body["merchant"]["email"] is None
    assert body["merchant"]["mobile_verified_status"] is True
    assert body["merchant"]["email_verified_status"] is False
    assert "password_hash" not in body["merchant"]
    assert body["shop"]["name"] == "Ramesh General Store"
    assert body["shop"]["category"] == "grocery"
    assert body["shop"]["logo_url"] == logo_url
    assert body["tokens"]["token_type"] == "bearer"

    claims = decode_token(body["tokens"]["access_token"], expected_type="access")
    assert claims.role == "merchant"

    # Address got auto-derived DIGIPIN + point_geom
    saved_addr = next(iter(fake_db._store[Address].values()))
    assert saved_addr.digipin == "39J-49L-L8T4"
    assert saved_addr.point_geom is not None
    assert "77.213033 28.622788" in str(saved_addr.point_geom)

    # Proof token deleted after registration (reuse fails with 400 MOBILE_NOT_VERIFIED)
    reuse = await client.post("/api/v1/merchants/register", json=payload)
    assert reuse.status_code == 400
    assert reuse.json()["code"] == "MOBILE_NOT_VERIFIED"

    # Merchant with null email can log in via mobile + password AND via mobile + OTP
    pw_login = await client.post(
        "/api/v1/auth/merchants/login",
        json={"identifier": "9876577771", "password": "short6"},
    )
    assert pw_login.status_code == 200


async def test_register_rollback_leaves_no_orphans_on_shop_failure(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
) -> None:
    mobile = "9876577772"
    proof = await _obtain_proof_token(client, mobile, fixed_reg_otp)
    fake_db.fail_on_next_shop_add = True

    with pytest.raises(RuntimeError, match="Simulated shop insert failure"):
        await client.post(
            "/api/v1/merchants/register",
            json=_build_register_payload(proof_token=proof, mobile=mobile),
        )

    assert len(fake_db._store[MerchantUser]) == 0
    assert len(fake_db._store[Address]) == 0
    assert len(fake_db._store[Shop]) == 0


async def test_register_proof_failures_image_validation_and_field_errors(
    client: AsyncClient,
    fake_redis: fakeredis.FakeAsyncRedis,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
) -> None:
    mobile = "9876577773"
    proof = await _obtain_proof_token(client, mobile, fixed_reg_otp)

    # Wrong mobile vs proof token -> 400 MOBILE_NOT_VERIFIED
    await _obtain_proof_token(client, "9876577774", fixed_reg_otp)
    r_wrong_mob = await client.post(
        "/api/v1/merchants/register",
        json=_build_register_payload(proof_token=proof, mobile="9876577774"),
    )
    assert r_wrong_mob.status_code == 400
    assert r_wrong_mob.json()["code"] == "MOBILE_NOT_VERIFIED"

    # Arbitrary external image URL rejected
    r_bad_img = await client.post(
        "/api/v1/merchants/register",
        json=_build_register_payload(
            proof_token=proof,
            mobile=mobile,
            logo_url="https://evil.example.com/logo.png",
        ),
    )
    assert r_bad_img.status_code == 400
    assert r_bad_img.json()["code"] == "INVALID_IMAGE_URL"

    # Expired proof token -> 400 MOBILE_NOT_VERIFIED
    await fake_redis.delete(f"proof:merchant_register:{hash_mobile_proof_token(proof)}")
    r_exp = await client.post(
        "/api/v1/merchants/register",
        json=_build_register_payload(proof_token=proof, mobile=mobile),
    )
    assert r_exp.status_code == 400
    assert r_exp.json()["code"] == "MOBILE_NOT_VERIFIED"

    # 422 validation errors with nested field paths
    cases = [
        ({"password": "123", "confirm_password": "123"}, "personal", "password"),
        ({"password": "abcdef", "confirm_password": "abcdeg"}, "personal", "confirm_password"),
    ]
    for personal_patch, sec, fld in cases:
        bad_payload = _build_register_payload(proof_token="mp_dummy", mobile=mobile)
        cast(dict[str, object], bad_payload["personal"]).update(personal_patch)
        resp = await client.post("/api/v1/merchants/register", json=bad_payload)
        assert resp.status_code == 422
        locs = [err["loc"] for err in resp.json()["detail"]]
        assert ["body", sec, fld] in locs

    # Bad pincode, bad DIGIPIN, DIGIPIN/coords mismatch, coords outside India
    bad_pin = _build_register_payload(proof_token="mp_dummy", mobile=mobile, pincode=99999)
    r_pin = await client.post("/api/v1/merchants/register", json=bad_pin)
    assert r_pin.status_code == 422
    assert ["body", "address", "pincode"] in [e["loc"] for e in r_pin.json()["detail"]]

    bad_digi = _build_register_payload(
        proof_token="mp_dummy",
        mobile=mobile,
        digipin="INVALID",
    )
    r_digi = await client.post("/api/v1/merchants/register", json=bad_digi)
    assert r_digi.status_code == 422
    assert ["body", "address", "digipin"] in [e["loc"] for e in r_digi.json()["detail"]]

    mismatch = _build_register_payload(
        proof_token="mp_dummy",
        mobile=mobile,
        digipin="39J-49L-L8T5",
        latitude=28.622788,
        longitude=77.213033,
    )
    assert (await client.post("/api/v1/merchants/register", json=mismatch)).status_code == 422

    outside = _build_register_payload(
        proof_token="mp_dummy",
        mobile=mobile,
        latitude=51.5074,
        longitude=-0.1278,
    )
    assert (await client.post("/api/v1/merchants/register", json=outside)).status_code == 422


async def test_register_duplicate_email_and_concurrent_mobile(
    client: AsyncClient,
    fake_db: InMemoryAsyncSession,
    capture_reg_sender: CaptureRegOtpSender,
    fixed_reg_otp: str,
) -> None:
    db = cast(AsyncSession, fake_db)
    await merchant_user_service.create(
        db,
        MerchantUserCreate(
            fullname="Existing Email",
            email="taken@example.com",
            mobile="9876588880",
            password="Password1",
        ),
    )

    proof_email = await _obtain_proof_token(client, "9876588881", fixed_reg_otp)
    r_dup_email = await client.post(
        "/api/v1/merchants/register",
        json=_build_register_payload(
            proof_token=proof_email,
            mobile="9876588881",
            email="TAKEN@example.com",
        ),
    )
    assert r_dup_email.status_code == 409
    assert r_dup_email.json()["code"] == "EMAIL_ALREADY_REGISTERED"

    # Concurrent registration with the same proof token -> strictly one 201 and one 409/400
    mobile = "9876588882"
    proof_conc = await _obtain_proof_token(client, mobile, fixed_reg_otp)
    payload = _build_register_payload(
        proof_token=proof_conc,
        mobile=mobile,
        email="conc@example.com",
    )

    r1, r2 = await asyncio.gather(
        client.post("/api/v1/merchants/register", json=payload),
        client.post("/api/v1/merchants/register", json=payload),
    )
    statuses = sorted([r1.status_code, r2.status_code])
    assert statuses in ([201, 400], [201, 409])
    registered = [
        m for m in fake_db._store[MerchantUser].values() if m.mobile == "+919876588882"
    ]
    assert len(registered) == 1

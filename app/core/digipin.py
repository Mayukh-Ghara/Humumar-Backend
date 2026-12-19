import math
import re

# Official India Post / IIT Hyderabad / NRSC DIGIPIN specification bounds and 4x4 grid.
INDIA_MIN_LAT = 2.5
INDIA_MAX_LAT = 38.5
INDIA_MIN_LON = 63.5
INDIA_MAX_LON = 99.5

DIGIPIN_GRID: tuple[tuple[str, ...], ...] = (
    ("F", "C", "9", "8"),
    ("J", "3", "2", "7"),
    ("K", "4", "5", "6"),
    ("L", "M", "P", "T"),
)

_DIGIPIN_INDEX: dict[str, tuple[int, int]] = {
    symbol: (row_idx, col_idx)
    for row_idx, row in enumerate(DIGIPIN_GRID)
    for col_idx, symbol in enumerate(row)
}

_DIGIPIN_RE = re.compile(r"^[2-9CFJKLMPT]{3}-?[2-9CFJKLMPT]{3}-?[2-9CFJKLMPT]{4}$")


def validate_india_coordinates(lat: float, lon: float) -> tuple[float, float]:
    """Validate latitude and longitude lie within India's DIGIPIN bounding box."""
    if not (math.isfinite(lat) and math.isfinite(lon)):
        raise ValueError("Coordinates must be finite numbers")
    if not (INDIA_MIN_LAT <= lat <= INDIA_MAX_LAT):
        raise ValueError(f"Latitude must be within India ({INDIA_MIN_LAT} to {INDIA_MAX_LAT})")
    if not (INDIA_MIN_LON <= lon <= INDIA_MAX_LON):
        raise ValueError(f"Longitude must be within India ({INDIA_MIN_LON} to {INDIA_MAX_LON})")
    return lat, lon


def normalize_digipin(value: str) -> str:
    """Validate and format a 10-character DIGIPIN as ``XXX-XXX-XXXX``."""
    cleaned = value.strip().upper()
    if not _DIGIPIN_RE.match(cleaned):
        raise ValueError(
            "DIGIPIN must be 10 characters from [2-9CFJKLMPT] (e.g. 39J-49L-L8T4)"
        )
    compact = cleaned.replace("-", "")
    return f"{compact[:3]}-{compact[3:6]}-{compact[6:]}"


def encode_digipin(lat: float, lon: float) -> str:
    """Encode WGS84 latitude and longitude into an India Post DIGIPIN."""
    validate_india_coordinates(lat, lon)

    min_lat = INDIA_MIN_LAT
    max_lat = INDIA_MAX_LAT
    min_lon = INDIA_MIN_LON
    max_lon = INDIA_MAX_LON

    chars: list[str] = []
    for level in range(1, 11):
        lat_div = (max_lat - min_lat) / 4.0
        lon_div = (max_lon - min_lon) / 4.0

        row = 3 - math.floor((lat - min_lat) / lat_div)
        col = math.floor((lon - min_lon) / lon_div)
        row = max(0, min(row, 3))
        col = max(0, min(col, 3))

        chars.append(DIGIPIN_GRID[row][col])
        if level in (3, 6):
            chars.append("-")

        max_lat = min_lat + lat_div * (4 - row)
        min_lat = min_lat + lat_div * (3 - row)
        min_lon = min_lon + lon_div * col
        max_lon = min_lon + lon_div

    return "".join(chars)


def decode_digipin_bounds(code: str) -> tuple[float, float, float, float]:
    """Decode a DIGIPIN into its cell bounding box ``(min_lat, max_lat, min_lon, max_lon)``."""
    compact = normalize_digipin(code).replace("-", "")
    min_lat = INDIA_MIN_LAT
    max_lat = INDIA_MAX_LAT
    min_lon = INDIA_MIN_LON
    max_lon = INDIA_MAX_LON

    for symbol in compact:
        row, col = _DIGIPIN_INDEX[symbol]
        lat_div = (max_lat - min_lat) / 4.0
        lon_div = (max_lon - min_lon) / 4.0
        max_lat = min_lat + lat_div * (4 - row)
        min_lat = min_lat + lat_div * (3 - row)
        min_lon = min_lon + lon_div * col
        max_lon = min_lon + lon_div

    return min_lat, max_lat, min_lon, max_lon


def digipin_matches_coordinates(code: str, lat: float, lon: float) -> bool:
    """Return True if the DIGIPIN matches the cell computed from ``(lat, lon)``."""
    return normalize_digipin(code) == encode_digipin(lat, lon)

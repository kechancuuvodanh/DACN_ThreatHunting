from config.settings import (
    ADMIN_ACCOUNT_EXACT,
    ADMIN_HIGH_RISK_REASON_KEYWORDS,
    ADMIN_ROUTINE_ALLOWED_PROCS,
    PRIVILEGED_ACCOUNT_KEYWORDS,
    SYSTEM_ACCOUNT_EXACT,
    SYSTEM_ACCOUNT_PREFIXES,
)


def classify_account_role(user_str):
    """Phân loại tài khoản thành: SYSTEM | ADMIN | STANDARD_USER | UNKNOWN."""
    raw = (user_str or "").strip().lower()
    if not raw or raw == "n/a":
        return "UNKNOWN"

    # Tách phần username sau dấu \ (vd: WIN10\Admin -> admin)
    short_name = raw.split("\\")[-1]

    if raw in SYSTEM_ACCOUNT_EXACT or raw.endswith("$") or any(raw.startswith(p) for p in SYSTEM_ACCOUNT_PREFIXES):
        return "SYSTEM"

    if raw in ADMIN_ACCOUNT_EXACT or short_name in ADMIN_ACCOUNT_EXACT:
        return "ADMIN"

    if any(kw in raw for kw in PRIVILEGED_ACCOUNT_KEYWORDS):
        return "ADMIN"

    return "STANDARD_USER"


def role_label_vn(role):
    return {
        "ADMIN": "Quản trị viên (ADMIN)",
        "STANDARD_USER": "Người dùng thường (STANDARD_USER)",
        "SYSTEM": "Hệ thống (SYSTEM)",
        "UNKNOWN": "Không xác định",
    }.get(role, role)


def is_high_risk_even_for_admin(score, reasons, is_weird_parent=False):
    """Kiểm tra hành vi có vượt ranh giới an toàn kể cả với tài khoản Admin hay không."""
    if is_weird_parent or score >= 45:
        return True
    joined = " ".join(reasons or []).lower()
    return any(kw in joined for kw in ADMIN_HIGH_RISK_REASON_KEYWORDS)


def is_routine_admin_tool(image_name):
    return (image_name or "").lower() in ADMIN_ROUTINE_ALLOWED_PROCS

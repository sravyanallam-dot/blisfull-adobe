"""
Blissful Abodes Hotel Booking System
Single-file Flask backend integrating AWS DynamoDB, AWS SNS, and IAM role-based access.
"""

from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
import json
import logging
import os
import re
import secrets
import uuid

import boto3
from botocore.exceptions import BotoCoreError, ClientError
import click
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


# ---------------------------------------------------------------------------
# Logging Configuration (never log secrets, passwords, or raw PII)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("blissful_abodes")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Application Factory & Configuration
# ---------------------------------------------------------------------------
app = Flask(__name__, template_folder="templates")

_configured_secret = os.environ.get("SECRET_KEY", "").strip()
if not _configured_secret:
    _configured_secret = secrets.token_hex(32)
    logger.warning(
        "SECRET_KEY environment variable is not set; using an ephemeral random key. "
        "Set SECRET_KEY in .env before running with multiple Gunicorn workers."
    )

app.config.update(
    SECRET_KEY=_configured_secret,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_env_bool("SESSION_COOKIE_SECURE", False),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    WTF_CSRF_ENABLED=_env_bool("CSRF_ENABLED", True),
    AWS_REGION=os.environ.get("AWS_REGION", "us-east-1"),
    DYNAMODB_ENDPOINT_URL=os.environ.get("DYNAMODB_ENDPOINT_URL", "").strip() or None,
    DYNAMODB_USERS_TABLE=os.environ.get("DYNAMODB_USERS_TABLE", "BlissfulAbodes_Users"),
    DYNAMODB_ROOMS_TABLE=os.environ.get("DYNAMODB_ROOMS_TABLE", "BlissfulAbodes_Rooms"),
    DYNAMODB_BOOKINGS_TABLE=os.environ.get("DYNAMODB_BOOKINGS_TABLE", "BlissfulAbodes_Bookings"),
    DYNAMODB_AUDIT_TABLE=os.environ.get("DYNAMODB_AUDIT_TABLE", "BlissfulAbodes_AuditLogs"),
    SNS_TOPIC_ARN=os.environ.get("SNS_TOPIC_ARN", "").strip(),
    PROJECT_TAG=os.environ.get("PROJECT_TAG", "BlissfulAbodes"),
)

VALID_ROLES = ("guest", "staff", "admin")
VALID_ROOM_TYPES = ("Standard", "Deluxe", "Suite", "Executive Suite")
VALID_ROOM_STATUSES = ("available", "maintenance")
ACTIVE_BOOKING_STATUSES = ("confirmed", "checked_in")
ALL_BOOKING_STATUSES = ("confirmed", "checked_in", "checked_out", "cancelled")
MAX_BOOKING_NIGHTS = 30
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


# ---------------------------------------------------------------------------
# AWS SDK (Boto3) Helpers — Uses IAM Instance Profile / Standard Credential Chain
# ---------------------------------------------------------------------------
def get_dynamodb_resource():
    kwargs = {"region_name": app.config["AWS_REGION"]}
    if app.config["DYNAMODB_ENDPOINT_URL"]:
        kwargs["endpoint_url"] = app.config["DYNAMODB_ENDPOINT_URL"]
    return boto3.resource("dynamodb", **kwargs)


def get_dynamodb_client():
    kwargs = {"region_name": app.config["AWS_REGION"]}
    if app.config["DYNAMODB_ENDPOINT_URL"]:
        kwargs["endpoint_url"] = app.config["DYNAMODB_ENDPOINT_URL"]
    return boto3.client("dynamodb", **kwargs)


def get_sns_client():
    return boto3.client("sns", region_name=app.config["AWS_REGION"])


def users_table():
    return get_dynamodb_resource().Table(app.config["DYNAMODB_USERS_TABLE"])


def rooms_table():
    return get_dynamodb_resource().Table(app.config["DYNAMODB_ROOMS_TABLE"])


def bookings_table():
    return get_dynamodb_resource().Table(app.config["DYNAMODB_BOOKINGS_TABLE"])


def audit_table():
    return get_dynamodb_resource().Table(app.config["DYNAMODB_AUDIT_TABLE"])


# ---------------------------------------------------------------------------
# Generic DynamoDB Pagination & Conversion Helpers
# ---------------------------------------------------------------------------
def to_plain(value):
    """Recursively convert DynamoDB Decimal values to int/float for templates and JSON."""
    if isinstance(value, Decimal):
        if value % 1 == 0:
            return int(value)
        return float(value)
    if isinstance(value, list):
        return [to_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: to_plain(v) for k, v in value.items()}
    return value


def scan_all(table, **kwargs) -> list[dict]:
    """Scan all pages of a DynamoDB table using LastEvaluatedKey."""
    items = []
    response = table.scan(**kwargs)
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response:
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
        response = table.scan(**kwargs)
        items.extend(response.get("Items", []))
    return [to_plain(item) for item in items]


def query_all(table, **kwargs) -> list[dict]:
    """Query all pages of a DynamoDB table or GSI using LastEvaluatedKey."""
    items = []
    response = table.query(**kwargs)
    items.extend(response.get("Items", []))
    while "LastEvaluatedKey" in response:
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
    return [to_plain(item) for item in items]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def log_audit_event(
    event_type: str,
    actor_id: str,
    actor_role: str,
    target_id: str,
    details: str,
) -> None:
    """Persist a non-PII operational audit event in DynamoDB."""
    try:
        audit_table().put_item(
            Item={
                "log_id": f"{utc_now_iso()}#{uuid.uuid4().hex[:10]}",
                "event_type": event_type,
                "actor_id": actor_id or "anonymous",
                "actor_role": actor_role or "anonymous",
                "target_id": target_id or "-",
                "details": details[:400],
                "created_at": utc_now_iso(),
            }
        )
    except (ClientError, BotoCoreError) as exc:
        logger.warning("Failed to write audit event %s: %s", event_type, exc)


# ---------------------------------------------------------------------------
# Validation Helpers
# ---------------------------------------------------------------------------
def normalize_email(raw_email: str) -> str:
    return (raw_email or "").strip().lower()


def is_valid_email(email: str) -> bool:
    return bool(email and len(email) <= 180 and EMAIL_REGEX.match(email))


def parse_date_range(check_in_str: str, check_out_str: str):
    """Validate check-in and check-out dates and return (check_in, check_out, nights) or error."""
    try:
        check_in = date.fromisoformat((check_in_str or "").strip())
        check_out = date.fromisoformat((check_out_str or "").strip())
    except ValueError:
        return None, None, 0, "Please enter valid check-in and check-out dates (YYYY-MM-DD)."

    today = date.today()
    if check_in < today:
        return None, None, 0, "Check-in date cannot be in the past."
    if check_out <= check_in:
        return None, None, 0, "Check-out date must be after the check-in date."

    nights = (check_out - check_in).days
    if nights > MAX_BOOKING_NIGHTS:
        return (
            None,
            None,
            0,
            f"Online bookings are limited to {MAX_BOOKING_NIGHTS} nights per reservation.",
        )
    return check_in, check_out, nights, None


def iter_nights(check_in: date, check_out: date) -> list[str]:
    """Return ISO date strings for each night in [check_in, check_out)."""
    return [
        (check_in + timedelta(days=offset)).isoformat()
        for offset in range((check_out - check_in).days)
    ]


def dates_overlap(start_a: str, end_a: str, start_b: str, end_b: str) -> bool:
    """Return True if [start_a, end_a) overlaps [start_b, end_b)."""
    return start_a < end_b and start_b < end_a


def parse_decimal_price(raw_price: str) -> Decimal | None:
    try:
        val = Decimal(str(raw_price).strip())
        if val <= 0 or val > Decimal("100000"):
            return None
        return val.quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        return None


# ---------------------------------------------------------------------------
# CSRF Protection & Session User Loading
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_globals():
    return {
        "csrf_token": get_csrf_token,
        "current_user": getattr(g, "user", None),
        "today_iso": date.today().isoformat(),
        "tomorrow_iso": (date.today() + timedelta(days=1)).isoformat(),
        "sns_configured": bool(app.config["SNS_TOPIC_ARN"]),
        "aws_region": app.config["AWS_REGION"],
    }


@app.before_request
def csrf_and_user_middleware():
    # 1. Verify CSRF on all state-changing POST requests
    if request.method == "POST" and app.config.get("WTF_CSRF_ENABLED", True):
        session_token = session.get("_csrf_token", "")
        submitted_token = (
            request.form.get("csrf_token")
            or request.headers.get("X-CSRF-Token")
            or ""
        )
        if not session_token or not secrets.compare_digest(session_token, submitted_token):
            logger.warning("CSRF verification failed on %s", request.path)
            abort(400, description="Invalid or expired security token. Please reload and try again.")

    # 2. Load authenticated user from DynamoDB and verify active flag
    g.user = None
    user_id = session.get("user_id")
    if user_id:
        try:
            resp = users_table().get_item(Key={"user_id": user_id})
            user = resp.get("Item")
            if user and user.get("record_type", "USER") == "USER" and user.get("is_active", True):
                g.user = to_plain(user)
            else:
                session.clear()
                flash("Your session expired or your account has been deactivated.", "warning")
        except (ClientError, BotoCoreError) as exc:
            logger.error("DynamoDB error loading session user: %s", exc)
            g.user = None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not g.user:
                flash("Please log in to access this page.", "warning")
                return redirect(url_for("login", next=request.path))
            if g.user.get("role") not in allowed_roles:
                logger.warning(
                    "Unauthorized access attempt by user=%s role=%s path=%s",
                    g.user.get("user_id"),
                    g.user.get("role"),
                    request.path,
                )
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


# ---------------------------------------------------------------------------
# User & Room Data Access Helpers
# ---------------------------------------------------------------------------
def get_user_by_email(email: str) -> dict | None:
    results = query_all(
        users_table(),
        IndexName="email-index",
        KeyConditionExpression="email = :e",
        ExpressionAttributeValues={":e": normalize_email(email)},
    )
    for item in results:
        if item.get("record_type", "USER") == "USER":
            return item
    return None


def list_all_users() -> list[dict]:
    items = scan_all(users_table())
    users = [u for u in items if u.get("record_type", "USER") == "USER"]
    users.sort(key=lambda u: u.get("created_at", ""), reverse=True)
    return users


def create_user_record(
    email: str,
    full_name: str,
    phone: str,
    password: str,
    role: str = "guest",
) -> tuple[dict | None, str | None]:
    """Create a user atomically with an EMAIL# uniqueness sentinel in DynamoDB."""
    norm_email = normalize_email(email)
    if not is_valid_email(norm_email):
        return None, "Please enter a valid email address."
    if len((full_name or "").strip()) < 2:
        return None, "Full name must be at least 2 characters."
    if len(password or "") < 8:
        return None, "Password must be at least 8 characters long."
    if role not in VALID_ROLES:
        return None, "Invalid role specified."

    user_id = f"USR-{uuid.uuid4().hex[:12].upper()}"
    now = utc_now_iso()
    password_hash = generate_password_hash(password)

    client = get_dynamodb_client()
    table_name = app.config["DYNAMODB_USERS_TABLE"]
    try:
        client.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": table_name,
                        "Item": {
                            "user_id": {"S": f"EMAIL#{norm_email}"},
                            "record_type": {"S": "EMAIL_LOCK"},
                            "owner_user_id": {"S": user_id},
                            "created_at": {"S": now},
                        },
                        "ConditionExpression": "attribute_not_exists(user_id)",
                    }
                },
                {
                    "Put": {
                        "TableName": table_name,
                        "Item": {
                            "user_id": {"S": user_id},
                            "record_type": {"S": "USER"},
                            "email": {"S": norm_email},
                            "full_name": {"S": full_name.strip()},
                            "phone": {"S": (phone or "").strip()[:30]},
                            "password_hash": {"S": password_hash},
                            "role": {"S": role},
                            "is_active": {"BOOL": True},
                            "sns_subscription_arn": {"S": ""},
                            "created_at": {"S": now},
                            "updated_at": {"S": now},
                        },
                        "ConditionExpression": "attribute_not_exists(user_id)",
                    }
                },
            ]
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "TransactionCanceledException":
            return None, "An account with this email address already exists."
        logger.error("DynamoDB error creating user: %s", code)
        return None, "Database error while creating account. Please try again."
    except BotoCoreError as exc:
        logger.error("AWS SDK error creating user: %s", exc)
        return None, "Unable to reach DynamoDB service."

    return {
        "user_id": user_id,
        "email": norm_email,
        "full_name": full_name.strip(),
        "phone": (phone or "").strip()[:30],
        "role": role,
        "is_active": True,
        "sns_subscription_arn": "",
        "created_at": now,
    }, None


def list_all_rooms() -> list[dict]:
    rooms = scan_all(rooms_table())
    rooms.sort(key=lambda r: str(r.get("room_number", r.get("room_id", ""))))
    return rooms


def list_all_bookings() -> list[dict]:
    items = scan_all(bookings_table())
    bookings = [b for b in items if b.get("record_type") == "BOOKING"]
    bookings.sort(key=lambda b: b.get("created_at", ""), reverse=True)
    return bookings


def get_bookings_for_room(room_id: str) -> list[dict]:
    return query_all(
        bookings_table(),
        IndexName="room_id-index",
        KeyConditionExpression="room_id = :rid",
        ExpressionAttributeValues={":rid": room_id},
    )


def get_bookings_for_user(user_id: str) -> list[dict]:
    bookings = query_all(
        bookings_table(),
        IndexName="user_id-index",
        KeyConditionExpression="user_id = :uid",
        ExpressionAttributeValues={":uid": user_id},
        ScanIndexForward=False,
    )
    bookings.sort(key=lambda b: b.get("created_at", ""), reverse=True)
    return bookings


def compute_room_live_status(room: dict, active_bookings: list[dict], today_str: str) -> str:
    """Compute real-time occupancy state from room maintenance flag + active bookings."""
    if room.get("status") == "maintenance":
        return "maintenance"
    room_bookings = [
        b
        for b in active_bookings
        if b.get("room_id") == room.get("room_id") and b.get("status") in ACTIVE_BOOKING_STATUSES
    ]
    if any(b.get("status") == "checked_in" for b in room_bookings):
        return "occupied"
    if any(
        b.get("status") == "confirmed"
        and b.get("check_in_date", "") <= today_str < b.get("check_out_date", "")
        for b in room_bookings
    ):
        return "reserved_today"
    return "available"


def is_room_available_for_dates(
    room: dict,
    room_bookings: list[dict],
    check_in_str: str,
    check_out_str: str,
) -> bool:
    if room.get("status") == "maintenance":
        return False
    for booking in room_bookings:
        if booking.get("status") in ACTIVE_BOOKING_STATUSES:
            if dates_overlap(
                check_in_str,
                check_out_str,
                booking.get("check_in_date", ""),
                booking.get("check_out_date", ""),
            ):
                return False
    return True


def release_booking_locks(booking: dict) -> None:
    """Delete LOCK#<room_id>#<date> records so cancelled/checked-out dates reopen immediately."""
    try:
        check_in = date.fromisoformat(booking["check_in_date"])
        check_out = date.fromisoformat(booking["check_out_date"])
    except (KeyError, ValueError):
        return

    nights = iter_nights(check_in, check_out)
    if not nights:
        return

    table = bookings_table()
    with table.batch_writer() as batch:
        for night_str in nights:
            lock_id = f"LOCK#{booking['room_id']}#{night_str}"
            batch.delete_item(Key={"booking_id": lock_id})


# ---------------------------------------------------------------------------
# AWS SNS Notification Helpers
# ---------------------------------------------------------------------------
def get_user_sns_subscription_status(email: str) -> dict:
    """Inspect real subscription state in AWS SNS without assuming confirmation."""
    topic_arn = app.config["SNS_TOPIC_ARN"]
    if not topic_arn:
        return {"configured": False, "status": "Not Configured", "subscription_arn": ""}

    norm_email = normalize_email(email)
    try:
        sns = get_sns_client()
        kwargs = {"TopicArn": topic_arn}
        while True:
            resp = sns.list_subscriptions_by_topic(**kwargs)
            for sub in resp.get("Subscriptions", []):
                if (
                    sub.get("Protocol") == "email"
                    and normalize_email(sub.get("Endpoint", "")) == norm_email
                ):
                    arn = sub.get("SubscriptionArn", "")
                    if arn == "PendingConfirmation":
                        return {
                            "configured": True,
                            "status": "PendingConfirmation",
                            "subscription_arn": arn,
                        }
                    if arn.startswith("arn:aws:sns:"):
                        return {
                            "configured": True,
                            "status": "Confirmed",
                            "subscription_arn": arn,
                        }
            next_token = resp.get("NextToken")
            if not next_token:
                break
            kwargs["NextToken"] = next_token
        return {"configured": True, "status": "Not Subscribed", "subscription_arn": ""}
    except (ClientError, BotoCoreError) as exc:
        logger.warning("Unable to query SNS subscription status: %s", exc)
        return {"configured": True, "status": "Unavailable", "subscription_arn": ""}


def subscribe_user_to_sns(user: dict) -> tuple[bool, str]:
    """Subscribe a user's email to SNS with a per-user FilterPolicy for privacy."""
    topic_arn = app.config["SNS_TOPIC_ARN"]
    if not topic_arn:
        return False, "SNS_TOPIC_ARN is not configured on this server."

    filter_policy = {"recipient_id": [user["user_id"], "ALL"]}
    try:
        sns = get_sns_client()
        resp = sns.subscribe(
            TopicArn=topic_arn,
            Protocol="email",
            Endpoint=user["email"],
            Attributes={"FilterPolicy": json.dumps(filter_policy)},
            ReturnSubscriptionArn=True,
        )
        sub_arn = resp.get("SubscriptionArn", "PendingConfirmation")
        users_table().update_item(
            Key={"user_id": user["user_id"]},
            UpdateExpression="SET sns_subscription_arn = :arn, updated_at = :u",
            ExpressionAttributeValues={":arn": sub_arn, ":u": utc_now_iso()},
        )
        log_audit_event(
            "SNS_SUBSCRIBED",
            user["user_id"],
            user["role"],
            topic_arn,
            f"Initiated SNS email subscription (status={sub_arn}).",
        )
        return (
            True,
            "SNS subscription request sent. Check your inbox and click 'Confirm subscription' "
            "before AWS SNS can deliver booking emails.",
        )
    except (ClientError, BotoCoreError) as exc:
        logger.error("SNS subscribe failed: %s", exc)
        return False, f"AWS SNS subscription failed: {getattr(exc, 'response', {}).get('Error', {}).get('Message', str(exc))}"


def publish_booking_sns_notification(event_type: str, booking: dict) -> tuple[str, str, str]:
    """
    Publish a non-PII booking status notification to AWS SNS.
    Returns (sns_status, message_id, human_note).
    """
    topic_arn = app.config["SNS_TOPIC_ARN"]
    if not topic_arn:
        return (
            "SKIPPED",
            "",
            "SNS_TOPIC_ARN is not configured; notification skipped.",
        )

    subject = f"Blissful Abodes: Booking {booking['booking_id']} {event_type.replace('_', ' ').title()}"
    # Keep payload free of sensitive personal data (no phone, password, or private notes)
    message_lines = [
        "Blissful Abodes Hotel Reservation Update",
        "----------------------------------------",
        f"Event: {event_type.replace('_', ' ').title()}",
        f"Booking ID: {booking['booking_id']}",
        f"Room: {booking.get('room_number')} ({booking.get('room_type')})",
        f"Check-In Date: {booking.get('check_in_date')}",
        f"Check-Out Date: {booking.get('check_out_date')}",
        f"Nights: {booking.get('nights')}",
        f"Total Amount: ${booking.get('total_price')}",
        f"Current Status: {booking.get('status', '').replace('_', ' ').title()}",
        f"Timestamp (UTC): {utc_now_iso()}",
        "",
        "Note: Delivered via AWS SNS only to confirmed topic subscribers matching this notification.",
    ]
    try:
        sns = get_sns_client()
        resp = sns.publish(
            TopicArn=topic_arn,
            Subject=subject[:100],
            Message="\n".join(message_lines),
            MessageAttributes={
                "recipient_id": {
                    "DataType": "String",
                    "StringValue": booking["user_id"],
                },
                "event_type": {
                    "DataType": "String",
                    "StringValue": event_type,
                },
            },
        )
        msg_id = resp.get("MessageId", "")
        log_audit_event(
            "SNS_PUBLISHED",
            booking["user_id"],
            "system",
            booking["booking_id"],
            f"Published {event_type} to SNS (MessageId={msg_id}).",
        )
        return (
            "PUBLISHED",
            msg_id,
            f"Notification published to AWS SNS (MessageId: {msg_id}). "
            "Email delivery requires a confirmed SNS subscription.",
        )
    except (ClientError, BotoCoreError) as exc:
        err_code = getattr(exc, "response", {}).get("Error", {}).get("Code", "SNSError")
        logger.error("SNS publish failed for booking %s: %s", booking["booking_id"], err_code)
        log_audit_event(
            "SNS_FAILED",
            booking["user_id"],
            "system",
            booking["booking_id"],
            f"SNS publish failed ({err_code}).",
        )
        return (
            "FAILED",
            "",
            f"AWS SNS publish failed ({err_code}). Booking saved in DynamoDB.",
        )


# ---------------------------------------------------------------------------
# Public Routes: Home, Room Search, Authentication
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    rooms = []
    bookings = []
    db_error = None
    try:
        rooms = list_all_rooms()
        bookings = list_all_bookings()
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error loading home page inventory: %s", exc)
        db_error = "Unable to connect to DynamoDB. Verify AWS region, table names, and IAM permissions."

    today_str = date.today().isoformat()
    available_today = 0
    for room in rooms:
        room["live_status"] = compute_room_live_status(room, bookings, today_str)
        if room["live_status"] == "available":
            available_today += 1

    return render_template(
        "index.html",
        featured_rooms=rooms[:6],
        total_rooms=len(rooms),
        available_today=available_today,
        db_error=db_error,
    )


@app.route("/rooms")
def browse_rooms():
    check_in_str = request.args.get("check_in", "").strip()
    check_out_str = request.args.get("check_out", "").strip()
    room_type = request.args.get("room_type", "").strip()
    guests_raw = request.args.get("guests", "").strip()
    max_price_raw = request.args.get("max_price", "").strip()

    date_filter_active = False
    date_error = None
    if check_in_str or check_out_str:
        ci, co, _, date_error = parse_date_range(check_in_str, check_out_str)
        if not date_error:
            date_filter_active = True
            check_in_str = ci.isoformat()
            check_out_str = co.isoformat()

    guests_min = None
    if guests_raw.isdigit() and int(guests_raw) > 0:
        guests_min = int(guests_raw)

    max_price = parse_decimal_price(max_price_raw) if max_price_raw else None

    rooms = []
    bookings = []
    db_error = None
    try:
        rooms = list_all_rooms()
        bookings = list_all_bookings()
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error loading rooms: %s", exc)
        db_error = "Failed to load room catalog from DynamoDB."

    today_str = date.today().isoformat()
    filtered_rooms = []
    for room in rooms:
        if room_type and room.get("room_type") != room_type:
            continue
        if guests_min and int(room.get("max_guests", 1)) < guests_min:
            continue
        if max_price is not None and Decimal(str(room.get("price_per_night", 0))) > max_price:
            continue

        room_bookings = [b for b in bookings if b.get("room_id") == room.get("room_id")]
        room["live_status"] = compute_room_live_status(room, room_bookings, today_str)
        if date_filter_active:
            room["available_for_dates"] = is_room_available_for_dates(
                room, room_bookings, check_in_str, check_out_str
            )
        else:
            room["available_for_dates"] = room["live_status"] != "maintenance"
        filtered_rooms.append(room)

    return render_template(
        "rooms.html",
        rooms=filtered_rooms,
        room_types=VALID_ROOM_TYPES,
        filters={
            "check_in": check_in_str,
            "check_out": check_out_str,
            "room_type": room_type,
            "guests": guests_raw,
            "max_price": max_price_raw,
        },
        date_filter_active=date_filter_active,
        date_error=date_error,
        db_error=db_error,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard_redirect"))

    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        email = request.form.get("email", "")
        phone = request.form.get("phone", "")
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        subscribe_alerts = request.form.get("subscribe_sns") == "on"

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html", form_data=request.form)

        # Public registration always enforces the least-privilege 'guest' role
        user, error = create_user_record(
            email=email,
            full_name=full_name,
            phone=phone,
            password=password,
            role="guest",
        )
        if error:
            flash(error, "danger")
            return render_template("register.html", form_data=request.form)

        log_audit_event(
            "USER_REGISTERED",
            user["user_id"],
            "guest",
            user["user_id"],
            "New guest account registered.",
        )

        if subscribe_alerts and app.config["SNS_TOPIC_ARN"]:
            _, sns_msg = subscribe_user_to_sns(user)
            flash(f"Registration successful! {sns_msg}", "success")
        else:
            flash("Registration successful! Please log in with your credentials.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", form_data={})


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard_redirect"))

    if request.method == "POST":
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        if not is_valid_email(email) or not password:
            flash("Please enter a valid email and password.", "danger")
            return render_template("login.html", email=email)

        try:
            user = get_user_by_email(email)
        except (ClientError, BotoCoreError) as exc:
            logger.error("Login query error: %s", exc)
            flash("Unable to verify credentials with DynamoDB right now.", "danger")
            return render_template("login.html", email=email)

        if not user or not check_password_hash(user.get("password_hash", ""), password):
            flash("Invalid email address or password.", "danger")
            return render_template("login.html", email=email)

        if not user.get("is_active", True):
            flash("Your account has been deactivated by an administrator.", "danger")
            return render_template("login.html", email=email)

        # Rotate session token upon authentication while issuing a fresh CSRF token
        session.clear()
        session.permanent = True
        session["user_id"] = user["user_id"]
        session["_csrf_token"] = secrets.token_urlsafe(32)

        log_audit_event(
            "AUTH_LOGIN",
            user["user_id"],
            user["role"],
            user["user_id"],
            "User signed in.",
        )

        flash(f"Welcome back, {user['full_name']}!", "success")
        next_url = request.args.get("next", "")
        if next_url and next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        return redirect(url_for("dashboard_redirect_for_role", role=user["role"]))

    return render_template("login.html", email="")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("index"))


@app.route("/dashboard-home")
@login_required
def dashboard_redirect():
    return redirect(url_for("dashboard_redirect_for_role", role=g.user["role"]))


@app.route("/redirect/<role>")
@login_required
def dashboard_redirect_for_role(role: str):
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    if g.user["role"] == "staff":
        return redirect(url_for("staff_dashboard"))
    return redirect(url_for("guest_dashboard"))


# ---------------------------------------------------------------------------
# Guest Workflows: Book Room, My Bookings, Cancel, Profile & SNS
# ---------------------------------------------------------------------------
@app.route("/book/<room_id>", methods=["GET", "POST"])
@login_required
def book_room(room_id: str):
    try:
        room_resp = rooms_table().get_item(Key={"room_id": room_id})
        room = to_plain(room_resp.get("Item")) if room_resp.get("Item") else None
        if not room:
            abort(404)
        room_bookings = [
            b
            for b in get_bookings_for_room(room_id)
            if b.get("status") in ACTIVE_BOOKING_STATUSES
        ]
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error loading room %s: %s", room_id, exc)
        flash("Database error loading room details.", "danger")
        return redirect(url_for("browse_rooms"))

    if request.method == "POST":
        check_in_str = request.form.get("check_in", "").strip()
        check_out_str = request.form.get("check_out", "").strip()
        guests_raw = request.form.get("guests_count", "1").strip()
        special_requests = request.form.get("special_requests", "").strip()[:300]

        if room.get("status") == "maintenance":
            flash("This room is currently under maintenance and cannot be booked.", "danger")
            return redirect(url_for("book_room", room_id=room_id))

        check_in, check_out, nights, date_err = parse_date_range(check_in_str, check_out_str)
        if date_err:
            flash(date_err, "danger")
            return render_template(
                "book_room.html",
                room=room,
                room_bookings=room_bookings,
                form_data=request.form,
            )

        if not guests_raw.isdigit() or int(guests_raw) < 1:
            flash("Guest count must be at least 1.", "danger")
            return render_template(
                "book_room.html",
                room=room,
                room_bookings=room_bookings,
                form_data=request.form,
            )
        guests_count = int(guests_raw)
        if guests_count > int(room.get("max_guests", 1)):
            flash(
                f"Maximum occupancy for Room {room['room_number']} is {room['max_guests']} guests.",
                "danger",
            )
            return render_template(
                "book_room.html",
                room=room,
                room_bookings=room_bookings,
                form_data=request.form,
            )

        price_per_night = Decimal(str(room["price_per_night"])).quantize(Decimal("0.01"))
        total_price = (price_per_night * nights).quantize(Decimal("0.01"))
        booking_id = f"BK-{date.today().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        now = utc_now_iso()

        # Build atomic DynamoDB transaction: 1 booking item + 1 lock item per night
        table_name = app.config["DYNAMODB_BOOKINGS_TABLE"]
        transact_items = [
            {
                "Put": {
                    "TableName": table_name,
                    "Item": {
                        "booking_id": {"S": booking_id},
                        "record_type": {"S": "BOOKING"},
                        "user_id": {"S": g.user["user_id"]},
                        "guest_name": {"S": g.user["full_name"]},
                        "guest_email": {"S": g.user["email"]},
                        "room_id": {"S": room["room_id"]},
                        "room_number": {"S": str(room["room_number"])},
                        "room_type": {"S": room["room_type"]},
                        "check_in_date": {"S": check_in.isoformat()},
                        "check_out_date": {"S": check_out.isoformat()},
                        "nights": {"N": str(nights)},
                        "guests_count": {"N": str(guests_count)},
                        "total_price": {"N": str(total_price)},
                        "status": {"S": "confirmed"},
                        "special_requests": {"S": special_requests},
                        "sns_status": {"S": "PENDING"},
                        "sns_message_id": {"S": ""},
                        "created_at": {"S": now},
                        "updated_at": {"S": now},
                    },
                    "ConditionExpression": "attribute_not_exists(booking_id)",
                }
            }
        ]
        for night_str in iter_nights(check_in, check_out):
            transact_items.append(
                {
                    "Put": {
                        "TableName": table_name,
                        "Item": {
                            "booking_id": {"S": f"LOCK#{room['room_id']}#{night_str}"},
                            "record_type": {"S": "LOCK"},
                            "lock_room_id": {"S": room["room_id"]},
                            "lock_date": {"S": night_str},
                            "ref_booking_id": {"S": booking_id},
                            "created_at": {"S": now},
                        },
                        "ConditionExpression": "attribute_not_exists(booking_id)",
                    }
                }
            )

        try:
            get_dynamodb_client().transact_write_items(TransactItems=transact_items)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "TransactionCanceledException":
                flash(
                    "Room unavailable: one or more selected nights were already reserved. "
                    "Please choose different dates or another room.",
                    "danger",
                )
                return render_template(
                    "book_room.html",
                    room=room,
                    room_bookings=room_bookings,
                    form_data=request.form,
                )
            logger.error("DynamoDB booking transaction failed: %s", code)
            flash("Database error while saving reservation.", "danger")
            return render_template(
                "book_room.html",
                room=room,
                room_bookings=room_bookings,
                form_data=request.form,
            )
        except BotoCoreError as exc:
            logger.error("AWS SDK booking error: %s", exc)
            flash("Unable to reach DynamoDB service.", "danger")
            return render_template(
                "book_room.html",
                room=room,
                room_bookings=room_bookings,
                form_data=request.form,
            )

        booking_summary = {
            "booking_id": booking_id,
            "user_id": g.user["user_id"],
            "room_id": room["room_id"],
            "room_number": room["room_number"],
            "room_type": room["room_type"],
            "check_in_date": check_in.isoformat(),
            "check_out_date": check_out.isoformat(),
            "nights": nights,
            "total_price": str(total_price),
            "status": "confirmed",
        }
        sns_status, msg_id, sns_note = publish_booking_sns_notification(
            "BOOKING_CONFIRMED", booking_summary
        )
        try:
            bookings_table().update_item(
                Key={"booking_id": booking_id},
                UpdateExpression="SET sns_status = :ss, sns_message_id = :mid",
                ExpressionAttributeValues={":ss": sns_status, ":mid": msg_id},
            )
        except (ClientError, BotoCoreError):
            pass

        log_audit_event(
            "BOOKING_CREATED",
            g.user["user_id"],
            g.user["role"],
            booking_id,
            f"Booked room {room['room_number']} ({check_in.isoformat()} to {check_out.isoformat()}).",
        )
        flash(f"Reservation {booking_id} confirmed! {sns_note}", "success")
        return redirect(url_for("guest_dashboard"))

    pre_check_in = request.args.get("check_in", date.today().isoformat())
    pre_check_out = request.args.get(
        "check_out", (date.today() + timedelta(days=1)).isoformat()
    )
    return render_template(
        "book_room.html",
        room=room,
        room_bookings=room_bookings,
        form_data={"check_in": pre_check_in, "check_out": pre_check_out, "guests_count": 1},
    )


@app.route("/dashboard")
@login_required
def guest_dashboard():
    bookings = []
    db_error = None
    try:
        bookings = get_bookings_for_user(g.user["user_id"])
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error loading guest dashboard: %s", exc)
        db_error = "Could not load your bookings from DynamoDB."

    sns_info = get_user_sns_subscription_status(g.user["email"])
    active_count = sum(1 for b in bookings if b.get("status") in ACTIVE_BOOKING_STATUSES)
    return render_template(
        "guest_dashboard.html",
        bookings=bookings,
        active_count=active_count,
        sns_info=sns_info,
        db_error=db_error,
    )


@app.route("/bookings/<booking_id>/cancel", methods=["POST"])
@login_required
def cancel_booking(booking_id: str):
    try:
        resp = bookings_table().get_item(Key={"booking_id": booking_id})
        booking = to_plain(resp.get("Item")) if resp.get("Item") else None
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error fetching booking %s for cancel: %s", booking_id, exc)
        flash("Unable to retrieve booking details.", "danger")
        return redirect(url_for("dashboard_redirect"))

    if not booking or booking.get("record_type") != "BOOKING":
        abort(404)

    is_owner = booking.get("user_id") == g.user["user_id"]
    is_privileged = g.user["role"] in ("staff", "admin")
    if not is_owner and not is_privileged:
        abort(403)

    if booking.get("status") != "confirmed":
        flash(
            f"Booking {booking_id} cannot be cancelled because its status is '{booking.get('status')}'.",
            "warning",
        )
        return redirect(url_for("dashboard_redirect"))

    try:
        bookings_table().update_item(
            Key={"booking_id": booking_id},
            UpdateExpression="SET #st = :cancelled, updated_at = :u",
            ConditionExpression="#st = :confirmed",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":cancelled": "cancelled",
                ":confirmed": "confirmed",
                ":u": utc_now_iso(),
            },
        )
        release_booking_locks(booking)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "ConditionalCheckFailedException":
            flash("Booking status already changed.", "warning")
        else:
            logger.error("Error cancelling booking %s: %s", booking_id, code)
            flash("Database error while cancelling booking.", "danger")
        return redirect(url_for("dashboard_redirect"))

    booking["status"] = "cancelled"
    sns_status, msg_id, sns_note = publish_booking_sns_notification("BOOKING_CANCELLED", booking)
    try:
        bookings_table().update_item(
            Key={"booking_id": booking_id},
            UpdateExpression="SET sns_status = :ss, sns_message_id = :mid",
            ExpressionAttributeValues={":ss": sns_status, ":mid": msg_id},
        )
    except (ClientError, BotoCoreError):
        pass

    log_audit_event(
        "BOOKING_CANCELLED",
        g.user["user_id"],
        g.user["role"],
        booking_id,
        f"Cancelled booking for room {booking.get('room_number')}.",
    )
    flash(f"Booking {booking_id} has been cancelled and room dates released. {sns_note}", "info")
    return redirect(url_for("staff_dashboard" if is_privileged and not is_owner else "guest_dashboard"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        action = request.form.get("action", "update_profile")
        if action == "sns_subscribe":
            ok, msg = subscribe_user_to_sns(g.user)
            flash(msg, "success" if ok else "danger")
            return redirect(url_for("profile"))

        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()[:30]
        if len(full_name) < 2:
            flash("Full name must be at least 2 characters.", "danger")
            return redirect(url_for("profile"))

        try:
            users_table().update_item(
                Key={"user_id": g.user["user_id"]},
                UpdateExpression="SET full_name = :fn, phone = :ph, updated_at = :u",
                ExpressionAttributeValues={
                    ":fn": full_name,
                    ":ph": phone,
                    ":u": utc_now_iso(),
                },
            )
            flash("Profile details updated.", "success")
        except (ClientError, BotoCoreError) as exc:
            logger.error("Profile update failed: %s", exc)
            flash("Failed to update profile in DynamoDB.", "danger")
        return redirect(url_for("profile"))

    sns_info = get_user_sns_subscription_status(g.user["email"])
    return render_template("profile.html", sns_info=sns_info)


# ---------------------------------------------------------------------------
# Staff Dashboard: Real-Time Occupancy & Reservation Operations
# ---------------------------------------------------------------------------
@app.route("/staff")
@roles_required("staff", "admin")
def staff_dashboard():
    status_filter = request.args.get("status", "").strip()
    search_query = request.args.get("q", "").strip().lower()

    rooms = []
    bookings = []
    db_error = None
    try:
        rooms = list_all_rooms()
        bookings = list_all_bookings()
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error loading staff dashboard: %s", exc)
        db_error = "Unable to load live occupancy data from DynamoDB."

    today_str = date.today().isoformat()
    occupancy_counts = {"available": 0, "reserved_today": 0, "occupied": 0, "maintenance": 0}
    for room in rooms:
        live = compute_room_live_status(room, bookings, today_str)
        room["live_status"] = live
        occupancy_counts[live] = occupancy_counts.get(live, 0) + 1

    filtered_bookings = []
    for b in bookings:
        if status_filter and b.get("status") != status_filter:
            continue
        if search_query:
            haystack = " ".join(
                [
                    str(b.get("booking_id", "")),
                    str(b.get("guest_name", "")),
                    str(b.get("guest_email", "")),
                    str(b.get("room_number", "")),
                ]
            ).lower()
            if search_query not in haystack:
                continue
        filtered_bookings.append(b)

    return render_template(
        "staff_dashboard.html",
        rooms=rooms,
        bookings=filtered_bookings,
        occupancy_counts=occupancy_counts,
        status_filter=status_filter,
        search_query=search_query,
        db_error=db_error,
    )


@app.route("/staff/rooms/<room_id>/status", methods=["POST"])
@roles_required("staff", "admin")
def staff_update_room_status(room_id: str):
    new_status = request.form.get("status", "").strip()
    if new_status not in VALID_ROOM_STATUSES:
        flash("Invalid room status.", "danger")
        return redirect(url_for("staff_dashboard"))

    try:
        rooms_table().update_item(
            Key={"room_id": room_id},
            UpdateExpression="SET #st = :s, updated_at = :u",
            ConditionExpression="attribute_exists(room_id)",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":s": new_status, ":u": utc_now_iso()},
        )
        log_audit_event(
            "ROOM_STATUS_UPDATED",
            g.user["user_id"],
            g.user["role"],
            room_id,
            f"Room operational status set to {new_status}.",
        )
        flash(f"Room {room_id} status updated to {new_status}.", "success")
    except ClientError as exc:
        logger.error("Error updating room %s status: %s", room_id, exc)
        flash("Failed to update room status.", "danger")
    return redirect(url_for("staff_dashboard"))


@app.route("/staff/bookings/<booking_id>/status", methods=["POST"])
@roles_required("staff", "admin")
def staff_update_booking_status(booking_id: str):
    target_status = request.form.get("status", "").strip()
    allowed_transitions = {
        "checked_in": "confirmed",
        "checked_out": "checked_in",
        "cancelled": "confirmed",
    }
    if target_status not in allowed_transitions:
        flash("Unsupported booking transition.", "danger")
        return redirect(url_for("staff_dashboard"))

    required_current = allowed_transitions[target_status]
    try:
        resp = bookings_table().get_item(Key={"booking_id": booking_id})
        booking = to_plain(resp.get("Item")) if resp.get("Item") else None
        if not booking or booking.get("record_type") != "BOOKING":
            abort(404)

        bookings_table().update_item(
            Key={"booking_id": booking_id},
            UpdateExpression="SET #st = :next_st, updated_at = :u",
            ConditionExpression="#st = :req_st",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":next_st": target_status,
                ":req_st": required_current,
                ":u": utc_now_iso(),
            },
        )
        if target_status in ("checked_out", "cancelled"):
            release_booking_locks(booking)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "ConditionalCheckFailedException":
            flash(
                f"Booking {booking_id} must be '{required_current}' to transition to '{target_status}'.",
                "warning",
            )
        else:
            logger.error("Error updating booking %s: %s", booking_id, code)
            flash("Database error updating booking status.", "danger")
        return redirect(url_for("staff_dashboard"))

    booking["status"] = target_status
    event_map = {
        "checked_in": "GUEST_CHECKED_IN",
        "checked_out": "GUEST_CHECKED_OUT",
        "cancelled": "BOOKING_CANCELLED",
    }
    sns_status, msg_id, sns_note = publish_booking_sns_notification(
        event_map[target_status], booking
    )
    try:
        bookings_table().update_item(
            Key={"booking_id": booking_id},
            UpdateExpression="SET sns_status = :ss, sns_message_id = :mid",
            ExpressionAttributeValues={":ss": sns_status, ":mid": msg_id},
        )
    except (ClientError, BotoCoreError):
        pass

    log_audit_event(
        event_map[target_status],
        g.user["user_id"],
        g.user["role"],
        booking_id,
        f"Staff transitioned booking {booking_id} to {target_status}.",
    )
    flash(f"Booking {booking_id} marked as {target_status.replace('_', ' ')}. {sns_note}", "success")
    return redirect(url_for("staff_dashboard"))


# ---------------------------------------------------------------------------
# Admin Dashboard: User Roles, Inventory CRUD, System Analytics & Audit Logs
# ---------------------------------------------------------------------------
@app.route("/admin")
@roles_required("admin")
def admin_dashboard():
    users = []
    rooms = []
    bookings = []
    logs = []
    db_error = None
    try:
        users = list_all_users()
        rooms = list_all_rooms()
        bookings = list_all_bookings()
        logs = scan_all(audit_table())
        logs.sort(key=lambda l: l.get("created_at", ""), reverse=True)
        logs = logs[:25]
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error loading admin dashboard: %s", exc)
        db_error = "Error loading DynamoDB administrative data."

    today_str = date.today().isoformat()
    occupied_or_reserved = 0
    for room in rooms:
        room["live_status"] = compute_room_live_status(room, bookings, today_str)
        if room["live_status"] in ("occupied", "reserved_today"):
            occupied_or_reserved += 1

    total_revenue = Decimal("0.00")
    status_breakdown = {s: 0 for s in ALL_BOOKING_STATUSES}
    type_revenue = {t: Decimal("0.00") for t in VALID_ROOM_TYPES}

    for b in bookings:
        st = b.get("status", "confirmed")
        status_breakdown[st] = status_breakdown.get(st, 0) + 1
        if st in ("confirmed", "checked_in", "checked_out"):
            amt = Decimal(str(b.get("total_price", 0)))
            total_revenue += amt
            rtype = b.get("room_type", "Standard")
            type_revenue[rtype] = type_revenue.get(rtype, Decimal("0.00")) + amt

    occupancy_rate = round((occupied_or_reserved / len(rooms)) * 100, 1) if rooms else 0.0
    role_counts = {
        r: sum(1 for u in users if u.get("role") == r) for r in VALID_ROLES
    }

    analytics = {
        "total_revenue": str(total_revenue.quantize(Decimal("0.01"))),
        "occupancy_rate": occupancy_rate,
        "total_rooms": len(rooms),
        "occupied_or_reserved": occupied_or_reserved,
        "total_bookings": len(bookings),
        "total_users": len(users),
        "role_counts": role_counts,
        "status_breakdown": status_breakdown,
        "type_revenue": {k: str(v.quantize(Decimal("0.01"))) for k, v in type_revenue.items()},
    }

    return render_template(
        "admin_dashboard.html",
        users=users,
        rooms=rooms,
        logs=logs,
        analytics=analytics,
        valid_roles=VALID_ROLES,
        room_types=VALID_ROOM_TYPES,
        db_error=db_error,
    )


@app.route("/admin/users/create", methods=["POST"])
@roles_required("admin")
def admin_create_user():
    full_name = request.form.get("full_name", "")
    email = request.form.get("email", "")
    phone = request.form.get("phone", "")
    password = request.form.get("password", "")
    role = request.form.get("role", "staff")

    user, err = create_user_record(email, full_name, phone, password, role=role)
    if err:
        flash(err, "danger")
        return redirect(url_for("admin_dashboard"))

    log_audit_event(
        "ADMIN_CREATED_USER",
        g.user["user_id"],
        "admin",
        user["user_id"],
        f"Admin created {role} account.",
    )
    flash(f"Created {role} account for {user['email']}.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<user_id>/role", methods=["POST"])
@roles_required("admin")
def admin_update_user_role(user_id: str):
    new_role = request.form.get("role", "").strip()
    if new_role not in VALID_ROLES:
        flash("Invalid role selected.", "danger")
        return redirect(url_for("admin_dashboard"))

    if user_id == g.user["user_id"] and new_role != "admin":
        flash("You cannot demote your own currently signed-in admin account.", "warning")
        return redirect(url_for("admin_dashboard"))

    try:
        users_table().update_item(
            Key={"user_id": user_id},
            UpdateExpression="SET #r = :role, updated_at = :u",
            ConditionExpression="attribute_exists(user_id)",
            ExpressionAttributeNames={"#r": "role"},
            ExpressionAttributeValues={":role": new_role, ":u": utc_now_iso()},
        )
        log_audit_event(
            "ROLE_UPDATED",
            g.user["user_id"],
            "admin",
            user_id,
            f"Updated user role to {new_role}.",
        )
        flash(f"Updated user {user_id} role to {new_role}.", "success")
    except ClientError as exc:
        logger.error("Error updating user role: %s", exc)
        flash("Failed to update user role.", "danger")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<user_id>/toggle-active", methods=["POST"])
@roles_required("admin")
def admin_toggle_user_active(user_id: str):
    if user_id == g.user["user_id"]:
        flash("You cannot deactivate your own active admin account.", "warning")
        return redirect(url_for("admin_dashboard"))

    try:
        resp = users_table().get_item(Key={"user_id": user_id})
        target = resp.get("Item")
        if not target or target.get("record_type", "USER") != "USER":
            abort(404)
        new_state = not bool(target.get("is_active", True))
        users_table().update_item(
            Key={"user_id": user_id},
            UpdateExpression="SET is_active = :st, updated_at = :u",
            ExpressionAttributeValues={":st": new_state, ":u": utc_now_iso()},
        )
        log_audit_event(
            "USER_STATUS_TOGGLED",
            g.user["user_id"],
            "admin",
            user_id,
            f"Set user active status to {new_state}.",
        )
        flash(f"User {user_id} is now {'active' if new_state else 'deactivated'}.", "info")
    except (ClientError, BotoCoreError) as exc:
        logger.error("Error toggling user active status: %s", exc)
        flash("Failed to update user status.", "danger")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/rooms/create", methods=["POST"])
@roles_required("admin")
def admin_create_room():
    room_number = request.form.get("room_number", "").strip()
    room_type = request.form.get("room_type", "").strip()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    price = parse_decimal_price(request.form.get("price_per_night", ""))
    max_guests_raw = request.form.get("max_guests", "").strip()
    floor_raw = request.form.get("floor", "1").strip()
    amenities_raw = request.form.get("amenities", "")

    if not room_number or len(room_number) > 12:
        flash("Please enter a valid room number (1-12 chars).", "danger")
        return redirect(url_for("admin_dashboard"))
    if room_type not in VALID_ROOM_TYPES:
        flash("Please select a valid room type.", "danger")
        return redirect(url_for("admin_dashboard"))
    if price is None:
        flash("Please enter a valid positive nightly price.", "danger")
        return redirect(url_for("admin_dashboard"))
    if not max_guests_raw.isdigit() or not (1 <= int(max_guests_raw) <= 12):
        flash("Max guests must be between 1 and 12.", "danger")
        return redirect(url_for("admin_dashboard"))

    room_id = f"RM-{re.sub(r'[^A-Za-z0-9]', '', room_number).upper()}"
    amenities = [a.strip() for a in amenities_raw.split(",") if a.strip()][:12]
    floor = int(floor_raw) if floor_raw.isdigit() else 1
    now = utc_now_iso()

    try:
        rooms_table().put_item(
            Item={
                "room_id": room_id,
                "room_number": room_number,
                "room_type": room_type,
                "title": title or f"{room_type} Room {room_number}",
                "description": description or "Thoughtfully appointed accommodation with cloud-managed check-in.",
                "price_per_night": price,
                "max_guests": int(max_guests_raw),
                "floor": floor,
                "amenities": amenities or ["High-Speed Wi-Fi", "Smart TV", "Climate Control"],
                "status": "available",
                "created_at": now,
                "updated_at": now,
            },
            ConditionExpression="attribute_not_exists(room_id)",
        )
        log_audit_event(
            "ROOM_CREATED",
            g.user["user_id"],
            "admin",
            room_id,
            f"Added room {room_number} ({room_type}) at ${price}/night.",
        )
        flash(f"Room {room_number} added to inventory.", "success")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "ConditionalCheckFailedException":
            flash(f"Room {room_id} already exists.", "warning")
        else:
            logger.error("Failed creating room: %s", code)
            flash("Database error while adding room.", "danger")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/rooms/<room_id>/edit", methods=["POST"])
@roles_required("admin")
def admin_edit_room(room_id: str):
    price = parse_decimal_price(request.form.get("price_per_night", ""))
    status = request.form.get("status", "available").strip()
    max_guests_raw = request.form.get("max_guests", "2").strip()
    title = request.form.get("title", "").strip()

    if price is None or status not in VALID_ROOM_STATUSES or not max_guests_raw.isdigit():
        flash("Invalid room update values.", "danger")
        return redirect(url_for("admin_dashboard"))

    try:
        rooms_table().update_item(
            Key={"room_id": room_id},
            UpdateExpression="SET price_per_night = :p, #st = :s, max_guests = :mg, title = :t, updated_at = :u",
            ConditionExpression="attribute_exists(room_id)",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={
                ":p": price,
                ":s": status,
                ":mg": int(max_guests_raw),
                ":t": title or room_id,
                ":u": utc_now_iso(),
            },
        )
        log_audit_event(
            "ROOM_UPDATED",
            g.user["user_id"],
            "admin",
            room_id,
            f"Updated room rate=${price}, status={status}.",
        )
        flash(f"Updated room {room_id}.", "success")
    except ClientError as exc:
        logger.error("Room edit failed: %s", exc)
        flash("Failed to update room.", "danger")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/rooms/<room_id>/delete", methods=["POST"])
@roles_required("admin")
def admin_delete_room(room_id: str):
    try:
        active = [
            b
            for b in get_bookings_for_room(room_id)
            if b.get("status") in ACTIVE_BOOKING_STATUSES
        ]
        if active:
            flash(
                f"Cannot delete {room_id}: {len(active)} active or checked-in booking(s) exist.",
                "warning",
            )
            return redirect(url_for("admin_dashboard"))

        rooms_table().delete_item(
            Key={"room_id": room_id},
            ConditionExpression="attribute_exists(room_id)",
        )
        log_audit_event(
            "ROOM_DELETED",
            g.user["user_id"],
            "admin",
            room_id,
            f"Deleted room {room_id} from inventory.",
        )
        flash(f"Room {room_id} removed from inventory.", "info")
    except ClientError as exc:
        logger.error("Room delete failed: %s", exc)
        flash("Failed to delete room.", "danger")
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------
# Health Check & Error Handlers
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    db_ok = False
    try:
        get_dynamodb_client().describe_table(TableName=app.config["DYNAMODB_ROOMS_TABLE"])
        db_ok = True
    except (ClientError, BotoCoreError):
        db_ok = False

    return jsonify(
        {
            "status": "ok" if db_ok else "degraded",
            "service": "blissful-abodes",
            "region": app.config["AWS_REGION"],
            "dynamodb_connected": db_ok,
            "sns_configured": bool(app.config["SNS_TOPIC_ARN"]),
        }
    ), (200 if db_ok else 503)


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(500)
def handle_http_error(error):
    code = getattr(error, "code", 500)
    messages = {
        400: "Bad Request — Your session security token may have expired. Please go back and try again.",
        403: "Access Denied — You do not have permission to view this page.",
        404: "Page Not Found — The requested room, booking, or page does not exist.",
        500: "Internal Server Error — Something went wrong on the server. Check application logs for details.",
    }
    return (
        render_template(
            "error.html",
            error_code=code,
            error_message=messages.get(code, "An unexpected error occurred."),
        ),
        code,
    )


# ---------------------------------------------------------------------------
# Flask CLI Commands for Initialization (Tables, Sample Rooms, First Admin)
# ---------------------------------------------------------------------------
def _wait_table_active(client, table_name: str):
    waiter = client.get_waiter("table_exists")
    waiter.wait(TableName=table_name)


@app.cli.command("create-tables")
def cli_create_tables():
    """Create the four Blissful Abodes DynamoDB tables (on-demand billing)."""
    client = get_dynamodb_client()
    project_tag = [{"Key": "Project", "Value": app.config["PROJECT_TAG"]}]

    definitions = [
        {
            "TableName": app.config["DYNAMODB_USERS_TABLE"],
            "KeySchema": [{"AttributeName": "user_id", "KeyType": "HASH"}],
            "AttributeDefinitions": [
                {"AttributeName": "user_id", "AttributeType": "S"},
                {"AttributeName": "email", "AttributeType": "S"},
            ],
            "GlobalSecondaryIndexes": [
                {
                    "IndexName": "email-index",
                    "KeySchema": [{"AttributeName": "email", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            "BillingMode": "PAY_PER_REQUEST",
            "Tags": project_tag,
        },
        {
            "TableName": app.config["DYNAMODB_ROOMS_TABLE"],
            "KeySchema": [{"AttributeName": "room_id", "KeyType": "HASH"}],
            "AttributeDefinitions": [{"AttributeName": "room_id", "AttributeType": "S"}],
            "BillingMode": "PAY_PER_REQUEST",
            "Tags": project_tag,
        },
        {
            "TableName": app.config["DYNAMODB_BOOKINGS_TABLE"],
            "KeySchema": [{"AttributeName": "booking_id", "KeyType": "HASH"}],
            "AttributeDefinitions": [
                {"AttributeName": "booking_id", "AttributeType": "S"},
                {"AttributeName": "user_id", "AttributeType": "S"},
                {"AttributeName": "room_id", "AttributeType": "S"},
                {"AttributeName": "check_in_date", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
            ],
            "GlobalSecondaryIndexes": [
                {
                    "IndexName": "user_id-index",
                    "KeySchema": [
                        {"AttributeName": "user_id", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "room_id-index",
                    "KeySchema": [
                        {"AttributeName": "room_id", "KeyType": "HASH"},
                        {"AttributeName": "check_in_date", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
            "BillingMode": "PAY_PER_REQUEST",
            "Tags": project_tag,
        },
        {
            "TableName": app.config["DYNAMODB_AUDIT_TABLE"],
            "KeySchema": [{"AttributeName": "log_id", "KeyType": "HASH"}],
            "AttributeDefinitions": [{"AttributeName": "log_id", "AttributeType": "S"}],
            "BillingMode": "PAY_PER_REQUEST",
            "Tags": project_tag,
        },
    ]

    for table_def in definitions:
        name = table_def["TableName"]
        try:
            client.describe_table(TableName=name)
            click.echo(f"[SKIP] Table '{name}' already exists.")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                create_kwargs = dict(table_def)
                # Local endpoints may reject Tags; retry without Tags if unsupported
                try:
                    client.create_table(**create_kwargs)
                except ClientError:
                    create_kwargs.pop("Tags", None)
                    client.create_table(**create_kwargs)
                _wait_table_active(client, name)
                click.echo(f"[OK] Created table '{name}'.")
            else:
                raise


@app.cli.command("seed-rooms")
def cli_seed_rooms():
    """Seed synthetic sample hotel rooms into DynamoDB idempotently."""
    sample_rooms = [
        {
            "room_id": "RM-101",
            "room_number": "101",
            "room_type": "Standard",
            "title": "Cozy Garden Standard",
            "description": "Bright ground-floor room overlooking the courtyard garden with ergonomic workspace.",
            "price_per_night": Decimal("119.00"),
            "max_guests": 2,
            "floor": 1,
            "amenities": ["High-Speed Wi-Fi", "Queen Bed", "Work Desk", "Coffee Maker"],
        },
        {
            "room_id": "RM-102",
            "room_number": "102",
            "room_type": "Standard",
            "title": "Classic Twin Standard",
            "description": "Quiet twin-bed room ideal for colleagues or weekend travelers.",
            "price_per_night": Decimal("129.00"),
            "max_guests": 2,
            "floor": 1,
            "amenities": ["High-Speed Wi-Fi", "Twin Beds", "Smart TV", "Rain Shower"],
        },
        {
            "room_id": "RM-201",
            "room_number": "201",
            "room_type": "Deluxe",
            "title": "Skyline Deluxe King",
            "description": "Elevated king room with panoramic city windows, plush seating, and espresso bar.",
            "price_per_night": Decimal("179.00"),
            "max_guests": 3,
            "floor": 2,
            "amenities": ["King Bed", "City View", "Espresso Machine", "Mini Fridge"],
        },
        {
            "room_id": "RM-202",
            "room_number": "202",
            "room_type": "Deluxe",
            "title": "Balcony Deluxe Double",
            "description": "Spacious double-queen layout with private balcony and smart climate control.",
            "price_per_night": Decimal("195.00"),
            "max_guests": 4,
            "floor": 2,
            "amenities": ["Private Balcony", "Two Queen Beds", "Smart TV", "Breakfast Credit"],
        },
        {
            "room_id": "RM-301",
            "room_number": "301",
            "room_type": "Suite",
            "title": "Horizon Corner Suite",
            "description": "Separate living lounge and bedroom suite crafted for extended stays.",
            "price_per_night": Decimal("269.00"),
            "max_guests": 4,
            "floor": 3,
            "amenities": ["Separate Lounge", "King Bed", "Soaking Tub", "Lounge Access"],
        },
        {
            "room_id": "RM-302",
            "room_number": "302",
            "room_type": "Suite",
            "title": "Serenity Family Suite",
            "description": "Two-zone family suite with sofa sleeper, dining nook, and high-speed fiber.",
            "price_per_night": Decimal("289.00"),
            "max_guests": 5,
            "floor": 3,
            "amenities": ["Master Bedroom", "Sofa Sleeper", "Dining Nook", "Late Checkout"],
        },
        {
            "room_id": "RM-401",
            "room_number": "401",
            "room_type": "Executive Suite",
            "title": "Blissful Executive Penthouse",
            "description": "Top-floor executive suite with wraparound terrace, boardroom table, and concierge.",
            "price_per_night": Decimal("399.00"),
            "max_guests": 4,
            "floor": 4,
            "amenities": ["Wraparound Terrace", "Executive Lounge", "Private Bar", "Priority Check-In"],
        },
        {
            "room_id": "RM-402",
            "room_number": "402",
            "room_type": "Executive Suite",
            "title": "Presidential Wellness Suite",
            "description": "Luxury wellness suite featuring private spa bath, air purification, and panoramic views.",
            "price_per_night": Decimal("449.00"),
            "max_guests": 6,
            "floor": 4,
            "amenities": ["Spa Bath", "Panoramic View", "24/7 Concierge", "Complimentary Breakfast"],
        },
    ]

    table = rooms_table()
    now = utc_now_iso()
    for room in sample_rooms:
        item = dict(room)
        item["status"] = "available"
        item["created_at"] = now
        item["updated_at"] = now
        try:
            table.put_item(Item=item, ConditionExpression="attribute_not_exists(room_id)")
            click.echo(f"[OK] Seeded {item['room_id']} - {item['title']}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                click.echo(f"[SKIP] {item['room_id']} already exists.")
            else:
                raise


@app.cli.command("create-admin")
@click.option("--email", prompt=True, help="Administrator email address.")
@click.option("--name", prompt=True, help="Administrator full name.")
@click.option(
    "--password",
    prompt=True,
    hide_input=True,
    confirmation_prompt=True,
    help="Administrator password (minimum 8 characters).",
)
def cli_create_admin(email: str, name: str, password: str):
    """Securely create the initial Administrator account in DynamoDB."""
    user, err = create_user_record(
        email=email,
        full_name=name,
        phone="",
        password=password,
        role="admin",
    )
    if err:
        raise click.ClickException(err)
    log_audit_event(
        "CLI_ADMIN_CREATED",
        user["user_id"],
        "admin",
        user["user_id"],
        "Initial admin account provisioned via Flask CLI.",
    )
    click.echo(f"[OK] Admin user created: {user['email']} (ID: {user['user_id']})")


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=_env_bool("FLASK_DEBUG", False),
    )

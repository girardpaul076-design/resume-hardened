import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

import boto3
from boto3.dynamodb.conditions import Attr

_DYNAMODB = boto3.resource("dynamodb")

VISITOR_TABLE_NAME = os.environ["VISITOR_TABLE"]
METRICS_TABLE_NAME = os.environ["METRICS_TABLE"]
IP_HASH_SALT = os.environ["IP_HASH_SALT"]
VISITOR_COUNTER_ID = os.environ.get("VISITOR_COUNTER_ID", "resume-visitor-count")
ALLOWED_ORIGINS = {
    origin.strip().rstrip("/")
    for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
}

VISITOR_TABLE = _DYNAMODB.Table(VISITOR_TABLE_NAME)
METRICS_TABLE = _DYNAMODB.Table(METRICS_TABLE_NAME)

MALICIOUS_AGENTS: tuple[str, ...] = (
    "sqlmap",
    "nikto",
    "gobuster",
    "nmap",
    "masscan",
    "curl",
    "python-requests",
    "wpscan",
    "dirbuster",
)


def _get_cors_headers(request_origin: str) -> dict[str, str]:
    clean_origin = request_origin.strip().rstrip("/")
    headers = {
        "Content-Type": "application/json",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "OPTIONS,GET",
    }
    if clean_origin in ALLOWED_ORIGINS:
        headers["Access-Control-Allow-Origin"] = clean_origin
        headers["Vary"] = "Origin"
    return headers


def _response(status_code: int, body: str | dict[str, Any], request_origin: str = "") -> dict[str, Any]:
    encoded = body if isinstance(body, str) else json.dumps(body, default=str)
    return {
        "statusCode": status_code,
        "headers": _get_cors_headers(request_origin),
        "body": encoded,
    }


def _normalize_headers(raw_headers: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(raw_headers, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in raw_headers.items() if v is not None}


def _get_method(event: dict[str, Any]) -> str:
    http_info = event.get("requestContext", {}).get("http", {})
    return str(http_info.get("method") or event.get("httpMethod") or "").upper()


def _get_client_ip(headers: dict[str, str], event: dict[str, Any]) -> str:
    forwarded = headers.get("x-forwarded-for", "")
    if forwarded:
        first_ip = forwarded.split(",")[0].strip()
        if first_ip:
            return first_ip
    source_ip = event.get("requestContext", {}).get("http", {}).get("sourceIp")
    return str(source_ip) if source_ip else "0.0.0.0"


def _hash_ip(client_ip: str) -> str:
    return hashlib.sha256(f"{IP_HASH_SALT}:{client_ip}".encode("utf-8")).hexdigest()


def _detect_suspicious_agent(user_agent: str) -> bool:
    ua_lower = user_agent.lower()
    return any(agent in ua_lower for agent in MALICIOUS_AGENTS)


def _is_siem_read(method: str, event: dict[str, Any]) -> bool:
    if method != "GET":
        return False
    raw_path = unquote(str(event.get("rawPath") or event.get("path") or ""))
    query_params = event.get("queryStringParameters") or {}
    if not isinstance(query_params, dict):
        query_params = {}
    return (
        raw_path.rstrip("/").endswith("/siem")
        or query_params.get("view") == "siem"
    )


def _write_threat_event(hashed_ip: str, user_agent: str, request_id: str) -> None:
    timestamp = datetime.now(timezone.utc).isoformat()
    safe_ua = user_agent[:256]
    print(json.dumps({
        "alert": "SUSPICIOUS_SCAN_DETECTED",
        "hashed_ip": hashed_ip,
        "user_agent": safe_ua,
        "timestamp": timestamp,
    }))
    METRICS_TABLE.put_item(
        Item={
            "id": f"threat-{hashed_ip}-{request_id}",
            "timestamp": timestamp,
            "hashed_ip": hashed_ip,
            "user_agent": safe_ua,
            "severity": "MEDIUM",
            "request_id": request_id,
        }
    )


def _sync_visitor_count(increment: bool) -> int:
    if increment:
        resp = VISITOR_TABLE.update_item(
            Key={"id": VISITOR_COUNTER_ID},
            UpdateExpression="ADD visitor_count :inc",
            ExpressionAttributeValues={":inc": 1},
            ReturnValues="UPDATED_NEW",
        )
        return int(resp.get("Attributes", {}).get("visitor_count", 1))

    item = VISITOR_TABLE.get_item(Key={"id": VISITOR_COUNTER_ID}).get("Item", {})
    return int(item.get("visitor_count", 0))


def _fetch_recent_threats(limit: int = 50) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    scan_kwargs: dict[str, Any] = {
        "FilterExpression": Attr("hashed_ip").exists(),
    }

    while True:
        resp = METRICS_TABLE.scan(**scan_kwargs)
        items.extend(resp.get("Items", []))
        exclusive_start_key = resp.get("LastEvaluatedKey")
        if not exclusive_start_key:
            break
        scan_kwargs["ExclusiveStartKey"] = exclusive_start_key

    items.sort(key=lambda row: str(row.get("timestamp", "")), reverse=True)
    return items[:limit]


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    headers = _normalize_headers(event.get("headers"))
    request_origin = headers.get("origin", "")
    method = _get_method(event)

    if method == "OPTIONS":
        return _response(200, "", request_origin)

    try:
        siem_read = _is_siem_read(method, event)

        if siem_read and request_origin not in ALLOWED_ORIGINS:
            return _response(403, {"error": "Forbidden"}, request_origin)

        client_ip = _get_client_ip(headers, event)
        user_agent = headers.get("user-agent", "unknown")
        hashed_ip = _hash_ip(client_ip)
        is_suspicious = _detect_suspicious_agent(user_agent)

        if is_suspicious and not siem_read:
            request_id = str(getattr(context, "aws_request_id", "local-invocation"))
            _write_threat_event(hashed_ip, user_agent, request_id)

        current_count = _sync_visitor_count(increment=not siem_read)

        payload: dict[str, Any] = {
            "message": "Telemetry processed successfully",
            "visitor_count": current_count,
            "security_flagged": is_suspicious,
        }

        if siem_read:
            threats = _fetch_recent_threats()
            payload["threats"] = threats
            payload["threat_count"] = len(threats)

        return _response(200, payload, request_origin)

    except Exception as exc:
        print(f"Internal error processing telemetry: {exc}")
        return _response(500, {"error": "Internal server error"}, request_origin)

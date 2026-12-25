import base64
import hashlib
import ipaddress
import logging
import os
import re
import time
import urllib.error
from decimal import Decimal
from functools import lru_cache

import boto3
import duckdb
from botocore.exceptions import BotoCoreError, ClientError

from common import DB_KEY, DB_PATH, LISTS, duration, google_request, retry_delay


log = logging.getLogger(__name__)
log.setLevel(logging.INFO)
_etag = None
_cache = {}
_valid_threats = {"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"}
_valid_attributes = {"CANARY", "FRAME_ONLY"}


def normalize_domain(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Domain must be a non-empty string")
    if any(c in value for c in "/\\:@?#% \t\r\n"):
        raise ValueError("Expected a domain, not a URL")
    domain = re.sub(r"\.+", ".", value.strip(".")).lower()
    try:
        domain = ".".join(label.encode("idna").decode("ascii") for label in domain.split("."))
    except UnicodeError as error:
        raise ValueError("Invalid internationalized domain") from error
    labels = domain.split(".")
    if len(domain) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("Invalid domain")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("IP addresses are not supported")


@lru_cache(maxsize=1)
def parse_suffix_rules(psl):
    rules = set()
    exceptions = set()
    for line in psl.splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        is_exception = line.startswith("!")
        if is_exception:
            line = line[1:]
        parts = line.split(".")
        try:
            rule = ".".join(
                label if label == "*" else label.encode("idna").decode("ascii")
                for label in parts
            ).lower()
        except UnicodeError as error:
            raise ValueError("Invalid Public Suffix List rule") from error
        (exceptions if is_exception else rules).add(rule)
    return rules, exceptions


def host_expressions(domain, psl):
    labels = domain.split(".")
    rules, exceptions = parse_suffix_rules(psl)
    suffix_length = 1
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        if suffix in exceptions:
            suffix_length = len(labels) - i - 1
            break
        if suffix in rules:
            suffix_length = max(suffix_length, len(labels) - i)
        if i and "*." + suffix in rules:
            suffix_length = max(suffix_length, len(labels) - i + 1)
    if len(labels) <= suffix_length:
        raise ValueError("Domain must include a registrable name")
    registrable = len(labels) - suffix_length - 1
    hosts = {".".join(labels[registrable - offset:]) for offset in range(min(4, registrable + 1))}
    hosts.add(domain)
    return [host + "/" for host in sorted(hosts)]


def open_database():
    global _etag
    s3 = boto3.client("s3", region_name="us-east-2")
    etag = s3.head_object(Bucket=os.environ["BUCKET"], Key=DB_KEY)["ETag"]
    if etag != _etag or not os.path.exists(DB_PATH):
        temporary = DB_PATH + ".download"
        s3.download_file(os.environ["BUCKET"], DB_KEY, temporary)
        os.replace(temporary, DB_PATH)
        _etag = etag
    return duckdb.connect(DB_PATH, read_only=True)


def valid_details(item):
    return [
        detail for detail in item.get("fullHashDetails", [])
        if detail.get("threatType") in _valid_threats
        and all(attr in _valid_attributes for attr in detail.get("attributes", []))
    ]


def request_hashes(batch):
    table = boto3.resource("dynamodb", region_name="us-east-2").Table(os.environ["BACKOFF_TABLE"])
    item = table.get_item(Key={"name": "google"}, ConsistentRead=True).get("Item", {})
    now = time.time()
    if float(item.get("until", 0)) > now:
        raise ValueError("Google lookup backoff is active")
    try:
        response = google_request(
            "hashes:search",
            [("hashPrefixes", base64.urlsafe_b64encode(prefix).decode().rstrip("=")) for prefix in batch],
            timeout=15,
        )
    except (urllib.error.URLError, OSError) as error:
        failures = int(item.get("failures", 0)) + 1
        until = Decimal(str(time.time() + retry_delay(error, failures)))
        try:
            table.update_item(
                Key={"name": "google"},
                UpdateExpression="SET #until = :until, failures = :failures",
                ConditionExpression="attribute_not_exists(#until) OR #until < :until",
                ExpressionAttributeNames={"#until": "until"},
                ExpressionAttributeValues={":until": until, ":failures": failures},
            )
        except ClientError as conflict:
            if conflict.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        raise
    if item:
        try:
            table.delete_item(
                Key={"name": "google"},
                ConditionExpression="#until <= :started",
                ExpressionAttributeNames={"#until": "until"},
                ExpressionAttributeValues={":started": Decimal(str(now))},
            )
        except ClientError as conflict:
            if conflict.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
    return response


def confirm(prefixes):
    now = time.time()
    missing = [prefix for prefix in prefixes if prefix not in _cache or _cache[prefix][0] <= now]
    for start in range(0, len(missing), 30):
        batch = missing[start:start + 30]
        response = request_hashes(batch)
        expires = time.time() + duration(response.get("cacheDuration", "0s"))
        matched = {prefix: {} for prefix in batch}
        for item in response.get("fullHashes", []):
            full = base64.b64decode(item["fullHash"], validate=True)
            if len(full) != 32 or full[:4] not in matched:
                raise ValueError("Invalid full hash response")
            details = valid_details(item)
            if details:
                matched[full[:4]][full] = details
        for prefix in batch:
            _cache[prefix] = (expires, matched[prefix])
    return {prefix: _cache[prefix][1] for prefix in prefixes}


def lookup(domain, db, psl):
    normalized = normalize_domain(domain)
    hashes = [hashlib.sha256(expression.encode()).digest() for expression in host_expressions(normalized, psl)]
    prefixes = sorted({value[:4] for value in hashes})
    placeholders = ",".join("?" for _ in prefixes)
    found = {row[0] for row in db.execute(
        f"SELECT DISTINCT prefix FROM prefixes WHERE prefix IN ({placeholders})", prefixes
    ).fetchall()}
    if not found:
        return {"domain": domain, "status": "no_match"}
    confirmed = confirm(sorted(found))
    threats = [
        detail for value in hashes
        for detail in confirmed.get(value[:4], {}).get(value, [])
    ]
    return {"domain": domain, "status": "unsafe" if threats else "no_match", "threats": threats}


def handler(event, context):
    if not isinstance(event, dict):
        raise ValueError("Expected a JSON object")
    domains = event.get("domains")
    if domains is None and "domain" in event:
        domains = [event["domain"]]
    if not isinstance(domains, list) or not 1 <= len(domains) <= 100:
        raise ValueError("Provide domain or a list of 1 to 100 domains")
    try:
        db = open_database()
        try:
            rows = db.execute("SELECT name, updated, complete FROM lists").fetchall()
            updated = {name: timestamp for name, timestamp, complete in rows if complete}
            if any(name not in updated or time.time() - updated[name] >= 1800 for name in LISTS):
                raise ValueError("Database is incomplete or older than 30 minutes")
            row = db.execute("SELECT value FROM settings WHERE name='psl'").fetchone()
            if not row:
                raise ValueError("Public Suffix List is unavailable")
            results = []
            for domain in domains:
                try:
                    results.append(lookup(domain, db, row[0]))
                except ValueError as error:
                    results.append({"domain": domain, "status": "unknown", "reason": str(error)})
            return {"results": results, "database_updated": min(updated[name] for name in LISTS)}
        finally:
            db.close()
    except (BotoCoreError, ClientError, OSError, urllib.error.URLError, duckdb.Error, ValueError) as error:
        log.error("Lookup unavailable: %s", error)
        return {"results": [{"domain": domain, "status": "unknown", "reason": "Lookup unavailable"} for domain in domains]}

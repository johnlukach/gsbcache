import hashlib
import ipaddress
import logging
import re
import socket
import time
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote_from_bytes, unquote_to_bytes, urlsplit

import duckdb

from common import DB_KEY, LISTS


log = logging.getLogger(__name__)
log.setLevel(logging.INFO)


def unescape(value):
    value = value.encode("utf-8")
    while True:
        decoded = unquote_to_bytes(value)
        if decoded == value:
            return value
        value = decoded


def escape(value):
    safe = "".join(chr(c) for c in range(33, 127) if chr(c) not in "#%")
    return quote_from_bytes(value, safe=safe)


def normalize_host(host):
    host = re.sub(r"\.+", ".", host.strip(".")).lower()
    try:
        address = ipaddress.IPv6Address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.scope_id is not None:
            raise ValueError("IPv6 scope identifiers are not supported")
        mapped = address.ipv4_mapped
        if mapped is None and address in ipaddress.IPv6Network("64:ff9b::/96"):
            mapped = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return (str(mapped) if mapped is not None else f"[{address.compressed}]"), True

    if re.fullmatch(r"[0-9a-fx.]+", host):
        try:
            return socket.inet_ntoa(socket.inet_aton(host)), True
        except OSError as error:
            if re.fullmatch(r"[0-9.]+", host):
                raise ValueError("Invalid IPv4 address") from error

    if any(character in host for character in "/\\?@:"):
        raise ValueError("Invalid hostname")
    try:
        domain = ".".join(label.encode("idna").decode("ascii") for label in host.split("."))
    except UnicodeError as error:
        raise ValueError("Invalid internationalized domain") from error
    if not domain or len(domain) > 253 or any(not label for label in domain.split(".")):
        raise ValueError("Invalid domain")
    return escape(domain.encode("ascii")), False


def normalize_target(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Target must be a non-empty string")
    value = value.strip().replace("\t", "").replace("\r", "").replace("\n", "")
    if "://" not in value:
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            value = "http://" + value
        else:
            value = f"http://[{address}]"
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or "\\" in parts.netloc:
        raise ValueError("Expected a domain, IP address, or HTTP(S) URL")
    _ = parts.port
    try:
        host = unescape(parts.hostname).decode("utf-8")
    except UnicodeError as error:
        raise ValueError("Invalid hostname encoding") from error
    host, is_ip = normalize_host(host)

    path = unescape(parts.path or "/")
    trailing = path.endswith((b"/.", b"/..", b"/"))
    components = []
    for component in path.split(b"/"):
        if component == b"..":
            if components:
                components.pop()
        elif component and component != b".":
            components.append(component)
    path = b"/" + b"/".join(components)
    if components and trailing:
        path += b"/"
    path = escape(path)
    query = escape(unescape(parts.query))
    has_query = "?" in value.split("#", 1)[0]
    return host, is_ip, path, query, has_query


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


def url_expressions(target, psl):
    host, is_ip, path, query, has_query = normalize_target(target)
    hosts = [host] if is_ip else [value[:-1] for value in host_expressions(host, psl)]
    paths = {path}
    if has_query:
        paths.add(path + "?" + query)
    prefixes = 0
    for index, character in enumerate(path):
        if character == "/":
            paths.add(path[:index + 1])
            prefixes += 1
            if prefixes == 4:
                break
    return [host + path for host in hosts for path in paths]


def open_database():
    return duckdb.connect(str(Path(__file__).with_name(DB_KEY)), read_only=True)


def lookup(target, db, psl):
    hashes = [hashlib.sha256(expression.encode()).digest() for expression in url_expressions(target, psl)]
    prefixes = sorted({value[:4] for value in hashes})
    placeholders = ",".join("?" for _ in prefixes)
    found = db.execute(
        f"SELECT 1 FROM prefixes WHERE prefix IN ({placeholders}) LIMIT 1", prefixes
    ).fetchone()
    return {"target": target, "status": "possible_match" if found else "no_match"}


def handler(event, context):
    if not isinstance(event, dict):
        raise ValueError("Expected a JSON object")
    targets = event.get("targets")
    if targets is None and "target" in event:
        targets = [event["target"]]
    if not isinstance(targets, list) or not 1 <= len(targets) <= 100:
        raise ValueError("Provide target or a list of 1 to 100 targets")
    try:
        db = open_database()
        try:
            rows = db.execute("SELECT name, updated, complete FROM lists").fetchall()
            updated = {name: timestamp for name, timestamp, complete in rows if complete}
            if any(name not in updated for name in LISTS):
                raise ValueError("Database is incomplete")
            oldest = min(updated[name] for name in LISTS)
            row = db.execute("SELECT value FROM settings WHERE name='psl'").fetchone()
            if not row:
                raise ValueError("Public Suffix List is unavailable")
            results = []
            for target in targets:
                try:
                    results.append(lookup(target, db, row[0]))
                except ValueError as error:
                    results.append({"target": target, "status": "unknown", "reason": str(error)})
            response = {
                "results": results,
                "database_dated": datetime.fromtimestamp(oldest, UTC).isoformat(
                    timespec="seconds"
                ).replace("+00:00", "Z"),
            }
            if time.time() - oldest >= 1800:
                response["warning"] = "Database is at least 30 minutes old"
            return response
        finally:
            db.close()
    except (OSError, duckdb.Error, ValueError) as error:
        log.error("Lookup unavailable: %s", error)
        return {"results": [{"target": target, "status": "unknown", "reason": "Lookup unavailable"} for target in targets]}

import base64
import json
import logging
import os
import random
import time
import urllib.parse
import urllib.request
import urllib.error
from email.utils import parsedate_to_datetime

import boto3


LISTS = ("se-4b", "mw-4b", "uws-4b", "uwsa-4b", "pha-4b")
DB_KEY = "database.duckdb"
DB_PATH = "/tmp/gsbcache.duckdb"


def api_key():
    response = boto3.client("secretsmanager", region_name="us-east-2").get_secret_value(
        SecretId=os.environ["SECRET"]
    )
    value = json.loads(response["SecretString"])
    key = value.get("key")
    if not isinstance(key, str) or not key:
        raise ValueError("The gsbcache secret must contain a non-empty key field")
    return key


def google_request(method, params, timeout=60, key=None):
    query = urllib.parse.urlencode([("alt", "json"), *params])
    request = urllib.request.Request(
        f"https://safebrowsing.googleapis.com/v5/{method}?{query}",
        headers={"X-Goog-Api-Key": key if key is not None else api_key()},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def duration(value):
    if not isinstance(value, str) or not value.endswith("s"):
        raise ValueError("Invalid Google duration")
    seconds = float(value[:-1])
    if seconds < 0:
        raise ValueError("Negative Google duration")
    return seconds


def retry_delay(error, failures):
    delay = min(900 * 2 ** min(failures - 1, 7) * (1 + random.random()), 86400)
    if isinstance(error, urllib.error.HTTPError):
        retry_after = error.headers.get("Retry-After")
        if retry_after:
            if retry_after.isdecimal():
                delay = max(delay, int(retry_after))
            else:
                try:
                    delay = max(delay, parsedate_to_datetime(retry_after).timestamp() - time.time())
                except (TypeError, ValueError, OverflowError):
                    logging.warning("Invalid Retry-After header: %s", retry_after)
    return delay


def decode_rice(encoded):
    value = int(encoded.get("firstValue", 0))
    count = int(encoded.get("entriesCount", 0))
    parameter = int(encoded.get("riceParameter", 0))
    data = base64.b64decode(encoded.get("encodedData", ""), validate=True)
    if count < 0 or value < 0 or value >= 2**32:
        raise ValueError("Invalid Rice data")
    if count and not 3 <= parameter <= 30:
        raise ValueError("Invalid Rice parameter")
    yield value
    position = 0

    def bit():
        nonlocal position
        if position >= len(data) * 8:
            raise ValueError("Truncated Rice data")
        result = (data[position // 8] >> (position % 8)) & 1
        position += 1
        return result

    for _ in range(count):
        quotient = 0
        while bit():
            quotient += 1
            if quotient >= 2**32:
                raise ValueError("Rice value overflow")
        remainder = sum(bit() << i for i in range(parameter))
        value += (quotient << parameter) | remainder
        if value >= 2**32:
            raise ValueError("Rice value overflow")
        yield value

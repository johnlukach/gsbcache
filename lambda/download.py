import base64
import hashlib
import logging
import os
import time
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import boto3
import duckdb
from botocore.exceptions import BotoCoreError, ClientError

from common import DB_KEY, DB_PATH, LISTS, api_key, decode_rice, duration, google_request, retry_delay

DATA_DIR = "/tmp"
WORKING_DB_KEY = "working.duckdb"
REGIONS = ("us-east-1", "us-east-2", "us-west-2")


def publish_searches(s3):
    database = Path(DATA_DIR) / "published.duckdb"
    s3.download_file(os.environ["BUCKET"], DB_KEY, str(database))
    with duckdb.connect(str(database), read_only=True) as db:
        complete = {name for name, ready in db.execute("SELECT name, complete FROM lists").fetchall() if ready}
        if any(name not in complete for name in LISTS):
            raise ValueError("Cannot package an incomplete database")
        if not db.execute("SELECT value FROM settings WHERE name='psl'").fetchone():
            raise ValueError("Cannot package a database without the Public Suffix List")
    package = Path(DATA_DIR) / "search.zip"
    with ZipFile(package, "w") as archive:
        for name, source in (
            ("search.py", Path(__file__).with_name("search.py")),
            ("common.py", Path(__file__).with_name("common.py")),
            (DB_KEY, database),
        ):
            archive.writestr(ZipInfo(name), source.read_bytes(), compress_type=ZIP_DEFLATED)
    code = package.read_bytes()
    if len(code) > 50 * 1024 * 1024:
        raise ValueError("Search package exceeds Lambda's 50 MiB direct-upload limit")
    expected = base64.b64encode(hashlib.sha256(code).digest()).decode("ascii")
    failures = []
    for region in REGIONS:
        try:
            client = boto3.client("lambda", region_name=region)
            waiter = client.get_waiter("function_updated_v2")
            configuration = client.get_function_configuration(FunctionName="gsbcache-search")
            if configuration.get("LastUpdateStatus") == "InProgress":
                waiter.wait(FunctionName="gsbcache-search", WaiterConfig={"Delay": 1, "MaxAttempts": 30})
                configuration = client.get_function_configuration(FunctionName="gsbcache-search")
            if configuration.get("CodeSha256") == expected and configuration.get("LastUpdateStatus") == "Successful":
                continue
            client.update_function_code(FunctionName="gsbcache-search", ZipFile=code)
            waiter.wait(FunctionName="gsbcache-search", WaiterConfig={"Delay": 1, "MaxAttempts": 30})
            configuration = client.get_function_configuration(FunctionName="gsbcache-search")
            if configuration.get("LastUpdateStatus") != "Successful" or configuration.get("CodeSha256") != expected:
                raise RuntimeError(f"Search package verification failed in {region}")
        except (BotoCoreError, ClientError, RuntimeError):
            logging.exception("Search package publication failed in %s", region)
            failures.append(region)
    if failures:
        raise RuntimeError(f"Search package publication failed in {', '.join(failures)}")


def load_database(s3):
    for key in (WORKING_DB_KEY, DB_KEY):
        try:
            s3.download_file(os.environ["BUCKET"], key, DB_PATH)
            break
        except ClientError as error:
            if error.response["Error"]["Code"] not in ("404", "NoSuchKey", "NotFound"):
                raise
    else:
        if os.path.exists(DB_PATH):
            os.remove(DB_PATH)
    db = duckdb.connect(DB_PATH)
    db.execute("CREATE TABLE IF NOT EXISTS prefixes (name VARCHAR, prefix BLOB)")
    db.execute(
        "CREATE TABLE IF NOT EXISTS lists "
        "(name VARCHAR PRIMARY KEY, version VARCHAR, checksum VARCHAR, updated DOUBLE, complete BOOLEAN)"
    )
    db.execute("CREATE TABLE IF NOT EXISTS settings (name VARCHAR PRIMARY KEY, value VARCHAR)")
    return db


def update_public_suffix_list(db):
    row = db.execute("SELECT value FROM settings WHERE name='psl_updated'").fetchone()
    if row and time.time() - float(row[0]) < 7 * 86400:
        return
    with urllib.request.urlopen("https://publicsuffix.org/list/public_suffix_list.dat", timeout=60) as response:
        text = response.read().decode("utf-8")
    if "BEGIN ICANN DOMAINS" not in text or "END PRIVATE DOMAINS" not in text:
        raise ValueError("Invalid Public Suffix List")
    db.execute("INSERT OR REPLACE INTO settings VALUES ('psl', ?)", [text])
    db.execute("INSERT OR REPLACE INTO settings VALUES ('psl_updated', ?)", [str(time.time())])


def checksum(db, name):
    digest = hashlib.sha256()
    cursor = db.execute("SELECT prefix FROM prefixes WHERE name=? ORDER BY prefix", [name])
    while True:
        rows = cursor.fetchmany(10000)
        if not rows:
            break
        for (prefix,) in rows:
            digest.update(prefix)
    return base64.b64encode(digest.digest()).decode("ascii")


def write_values(path, values):
    with open(path, "w", encoding="ascii") as output:
        for value in values:
            output.write(f"{value}\n")


def apply_list(db, item):
    name = item["name"]
    old = db.execute("SELECT checksum FROM lists WHERE name=?", [name]).fetchone()
    if item.get("partialUpdate"):
        if old is None:
            raise ValueError(f"Partial update without prior list: {name}")
        if "compressedRemovals" in item:
            path = os.path.join(DATA_DIR, "removals.csv")
            write_values(path, decode_rice(item["compressedRemovals"]))
            db.execute("CREATE TEMP TABLE removals AS SELECT column0::BIGINT AS idx FROM read_csv(?, header=false, columns={'column0':'BIGINT'})", [path])
            invalid = db.execute(
                "SELECT count(*) FROM removals WHERE idx >= (SELECT count(*) FROM prefixes WHERE name=?)",
                [name],
            ).fetchone()[0]
            if invalid:
                raise ValueError(f"Invalid removal indices for {name}")
            db.execute(
                "DELETE FROM prefixes WHERE name=? AND prefix IN "
                "(SELECT prefix FROM (SELECT prefix, row_number() OVER (ORDER BY prefix)-1 AS idx "
                "FROM prefixes WHERE name=?) WHERE idx IN (SELECT idx FROM removals))",
                [name, name],
            )
            db.execute("DROP TABLE removals")
    else:
        db.execute("DELETE FROM prefixes WHERE name=?", [name])

    additions = [key for key in item if key.startswith("additions")]
    if additions and additions != ["additionsFourBytes"]:
        raise ValueError(f"Unsupported hash length in {name}")
    if additions:
        path = os.path.join(DATA_DIR, "additions.csv")
        write_values(path, (f"{value:08x}" for value in decode_rice(item[additions[0]])))
        db.execute(
            "INSERT INTO prefixes SELECT ?, from_hex(column0) FROM "
            "read_csv(?, header=false, columns={'column0':'VARCHAR'})",
            [name, path],
        )
    expected = item.get("sha256Checksum") or (old[0] if old else None)
    if not expected or checksum(db, name) != expected:
        raise ValueError(f"Checksum mismatch for {name}")
    if "version" not in item:
        raise ValueError(f"Missing version for {name}")
    db.execute(
        "INSERT OR REPLACE INTO lists VALUES (?, ?, ?, ?, ?)",
        [name, item["version"], expected, time.time(),
         duration(item.get("minimumWaitDuration", "0s")) > 0],
    )


def handler(event, context):
    s3 = boto3.client("s3", region_name="us-east-2")
    table = boto3.resource("dynamodb", region_name="us-east-2").Table(os.environ["STATE_TABLE"])
    if isinstance(event, dict) and event.get("publish") is True:
        table.put_item(Item={"name": "publication"})
        publish_searches(s3)
        table.delete_item(Key={"name": "publication"})
        return {"status": "ok"}
    db = None
    pending_publication = False
    try:
        while context.get_remaining_time_in_millis() > 120000:
            state = {
                item["name"]: item
                for item in table.scan(ConsistentRead=True)["Items"]
            }
            pending_publication = pending_publication or "publication" in state
            now = time.time()
            if float(state.get("backoff", {}).get("until", 0)) > now:
                break
            due = [name for name in LISTS if float(state.get(name, {}).get("until", 0)) <= now][:1]
            if not due:
                break
            if db is None:
                db = load_database(s3)
            params = [("names", name) for name in due]
            params.append(("sizeConstraints.maxUpdateEntries", "250000"))
            for name in due:
                row = db.execute("SELECT version FROM lists WHERE name=?", [name]).fetchone()
                if row and not state.get(name, {}).get("full", False):
                    params.append(("version", row[0]))
            key = api_key()
            # A failed or interrupted request must not cause immediate retries.
            for name in due:
                table.put_item(Item={"name": name, "until": Decimal(str(now + 86400)),
                                     "full": state.get(name, {}).get("full", False)})
            received_response = False
            try:
                response = google_request("hashLists:batchGet", params, key=key)
                received_response = True
                items = response["hashLists"]
                if [item["name"] for item in items] != due:
                    raise ValueError("Unexpected hash list response")
                received = time.time()
                for item in items:
                    name = item["name"]
                    wait = duration(item.get("minimumWaitDuration", "0s"))
                    table.put_item(Item={"name": name, "until": Decimal(str(received + wait)),
                                         "full": state.get(name, {}).get("full", False)})
                table.delete_item(Key={"name": "backoff"})
                db.execute("BEGIN")
                try:
                    update_public_suffix_list(db)
                    for item in items:
                        apply_list(db, item)
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    for item in items:
                        table.update_item(
                            Key={"name": item["name"]},
                            UpdateExpression="SET #full = :yes",
                            ExpressionAttributeNames={"#full": "full"},
                            ExpressionAttributeValues={":yes": True},
                        )
                    raise
                db.execute("CHECKPOINT")
                complete = {
                    name for name, ready in db.execute("SELECT name, complete FROM lists").fetchall()
                    if ready
                }
                db.close()
                db = None
                s3.upload_file(DB_PATH, os.environ["BUCKET"], WORKING_DB_KEY)
                if all(name in complete for name in LISTS):
                    table.put_item(Item={"name": "publication"})
                    pending_publication = True
                    s3.upload_file(DB_PATH, os.environ["BUCKET"], DB_KEY)
                db = duckdb.connect(DB_PATH)
                for name in due:
                    table.update_item(
                        Key={"name": name},
                        UpdateExpression="SET #full = :no",
                        ExpressionAttributeNames={"#full": "full"},
                        ExpressionAttributeValues={":no": False},
                    )
            except Exception as error:
                count = int(state.get("backoff", {}).get("count", 0)) + 1
                delay = retry_delay(error, count)
                if isinstance(error, urllib.error.HTTPError) and not received_response:
                    for name in due:
                        table.put_item(Item={
                            "name": name, "until": Decimal(str(time.time() + delay)),
                            "full": state.get(name, {}).get("full", False),
                        })
                table.put_item(Item={"name": "backoff", "count": count,
                                     "until": Decimal(str(time.time() + delay))})
                raise
        if pending_publication:
            publish_searches(s3)
            table.delete_item(Key={"name": "publication"})
        return {"status": "ok"}
    finally:
        if db is not None:
            db.close()

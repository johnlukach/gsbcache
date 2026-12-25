import base64
import hashlib
import io
import shutil
import sys
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import duckdb
import pytest
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lambda"))

import common
import download
import search


PSL = "com\nuk\nco.uk\n*.ck\n!www.ck\n"


def digest(values):
    return base64.b64encode(hashlib.sha256(b"".join(values)).digest()).decode()


def test_google_rice_example_and_truncation():
    encoded = {
        "firstValue": 489866504,
        "riceParameter": 30,
        "entriesCount": 2,
        "encodedData": base64.b64encode(bytes.fromhex("7400d2971bed497400")).decode(),
    }
    assert list(common.decode_rice(encoded)) == [0x1D32C508, 0x291BC542, 0xF7A502E5]
    encoded["encodedData"] = ""
    with pytest.raises(ValueError, match="Truncated"):
        list(common.decode_rice(encoded))


def test_full_partial_and_checksum_rollback(tmp_path, monkeypatch):
    monkeypatch.setattr(download, "DATA_DIR", str(tmp_path))
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE prefixes (name VARCHAR, prefix BLOB)")
    db.execute("CREATE TABLE lists (name VARCHAR PRIMARY KEY, version VARCHAR, checksum VARCHAR, updated DOUBLE, complete BOOLEAN)")
    first = (1).to_bytes(4, "big")
    second = (2).to_bytes(4, "big")
    db.execute("BEGIN")
    download.apply_list(db, {"name": "mw-4b", "version": "one",
                             "additionsFourBytes": {"firstValue": 1},
                             "sha256Checksum": digest([first])})
    db.execute("COMMIT")
    db.execute("BEGIN")
    download.apply_list(db, {"name": "mw-4b", "version": "two", "partialUpdate": True,
                             "compressedRemovals": {"firstValue": 0},
                             "additionsFourBytes": {"firstValue": 2},
                             "minimumWaitDuration": "300s",
                             "sha256Checksum": digest([second])})
    db.execute("COMMIT")
    assert db.execute("SELECT prefix FROM prefixes").fetchall() == [(second,)]
    db.execute("BEGIN")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        download.apply_list(db, {"name": "mw-4b", "version": "bad",
                                 "additionsFourBytes": {"firstValue": 1},
                                 "sha256Checksum": digest([second])})
    db.execute("ROLLBACK")
    assert db.execute("SELECT version FROM lists").fetchone()[0] == "two"
    assert db.execute("SELECT complete FROM lists").fetchone()[0] is True
    assert db.execute("SELECT prefix FROM prefixes").fetchall() == [(second,)]


def test_parent_hosts_follow_public_suffix_rules():
    assert set(search.host_expressions("a.b.c.d.example.com", PSL)) == {
        "a.b.c.d.example.com/", "b.c.d.example.com/", "c.d.example.com/",
        "d.example.com/", "example.com/",
    }
    assert set(search.host_expressions("x.example.co.uk", PSL)) == {
        "x.example.co.uk/", "example.co.uk/",
    }
    assert set(search.host_expressions("x.www.ck", PSL)) == {"x.www.ck/", "www.ck/"}
    with pytest.raises(ValueError):
        search.host_expressions("co.uk", PSL)


def test_lookup_confirms_prefix_and_caches_negative_response(monkeypatch):
    search._cache.clear()
    full = hashlib.sha256(b"example.com/").digest()
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE prefixes (name VARCHAR, prefix BLOB)")
    db.execute("INSERT INTO prefixes VALUES ('mw-4b', ?)", [full[:4]])
    calls = []

    def request(prefixes):
        calls.append(prefixes)
        return {"cacheDuration": "60s", "fullHashes": [
            {"fullHash": base64.b64encode(full).decode(),
             "fullHashDetails": [{"threatType": "MALWARE"}]},
        ]}

    monkeypatch.setattr(search, "request_hashes", request)
    assert search.lookup("Example.COM", db, PSL)["status"] == "unsafe"
    assert search.lookup("example.com", db, PSL)["status"] == "unsafe"
    assert len(calls) == 1
    search._cache.clear()
    monkeypatch.setattr(search, "request_hashes", lambda *args, **kwargs: {"cacheDuration": "60s"})
    assert search.lookup("example.com", db, PSL)["status"] == "no_match"
    assert full[:4] in search._cache


def test_search_backoff_is_shared_and_respects_retry_after(monkeypatch):
    class Table:
        item = {}

        def get_item(self, **kwargs):
            return {"Item": dict(self.item)} if self.item else {}

        def update_item(self, ExpressionAttributeValues, **kwargs):
            self.item = {"until": ExpressionAttributeValues[":until"],
                         "failures": ExpressionAttributeValues[":failures"]}

        def delete_item(self, **kwargs):
            self.item = {}

    table = Table()
    monkeypatch.setenv("BACKOFF_TABLE", "test-backoff")
    monkeypatch.setattr(search.boto3, "resource", lambda *args, **kwargs: SimpleNamespace(Table=lambda _: table))
    monkeypatch.setattr(search.time, "time", lambda: 1000)
    calls = []

    def failing_request(*args, **kwargs):
        calls.append(1)
        raise urllib.error.HTTPError("https://example.test", 429, "limited",
                                     {"Retry-After": "3600"}, io.BytesIO())

    monkeypatch.setattr(search, "google_request", failing_request)
    with pytest.raises(urllib.error.HTTPError):
        search.request_hashes([b"1234"])
    assert float(table.item["until"]) >= 4600
    with pytest.raises(ValueError, match="backoff"):
        search.request_hashes([b"5678"])
    assert len(calls) == 1
    monkeypatch.setattr(search.time, "time", lambda: 5000)
    monkeypatch.setattr(search, "google_request", lambda *args, **kwargs: {"cacheDuration": "10s"})
    assert search.request_hashes([b"1234"]) == {"cacheDuration": "10s"}
    assert not table.item


def test_downloader_persists_each_list_and_respects_wait(tmp_path, monkeypatch):
    database = tmp_path / "work.duckdb"
    stored = tmp_path / "stored.duckdb"
    monkeypatch.setattr(download, "DB_PATH", str(database))
    monkeypatch.setattr(download, "DATA_DIR", str(tmp_path))
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setenv("STATE_TABLE", "test-state")
    downloads = []

    class S3:
        def download_file(self, bucket, key, path):
            downloads.append(key)
            if not stored.exists():
                raise ClientError({"Error": {"Code": "404", "Message": "missing"}}, "HeadObject")
            shutil.copyfile(stored, path)

        def upload_file(self, path, bucket, key):
            shutil.copyfile(path, stored)

    class Table:
        def __init__(self):
            self.items = {}

        def scan(self, **kwargs):
            return {"Items": list(self.items.values())}

        def put_item(self, Item):
            self.items[Item["name"]] = Item

        def delete_item(self, Key):
            self.items.pop(Key["name"], None)

        def update_item(self, Key, ExpressionAttributeValues, **kwargs):
            self.items[Key["name"]]["full"] = next(iter(ExpressionAttributeValues.values()))

    table = Table()
    monkeypatch.setattr(download.boto3, "client", lambda *args, **kwargs: S3())
    monkeypatch.setattr(download.boto3, "resource", lambda *args, **kwargs: SimpleNamespace(Table=lambda _: table))
    monkeypatch.setattr(download, "update_public_suffix_list", lambda db: None)
    monkeypatch.setattr(download, "api_key", lambda: "test-key")
    calls = []

    def request(method, params, key):
        name = next(value for key, value in params if key == "names")
        calls.append(name)
        return {"hashLists": [{
            "name": name, "version": "version", "minimumWaitDuration": "300s",
            "additionsFourBytes": {"firstValue": 1},
            "sha256Checksum": digest([(1).to_bytes(4, "big")]),
        }]}

    monkeypatch.setattr(download, "google_request", request)
    context = SimpleNamespace(get_remaining_time_in_millis=lambda: 900000)
    assert download.handler({}, context) == {"status": "ok"}
    assert calls == list(common.LISTS)
    db = duckdb.connect(str(stored), read_only=True)
    assert db.execute("SELECT count(*) FROM lists WHERE complete").fetchone()[0] == len(common.LISTS)
    db.close()
    assert download.handler({}, context) == {"status": "ok"}
    assert calls == list(common.LISTS)
    assert len(downloads) == 1

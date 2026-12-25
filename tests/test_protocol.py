import base64
import hashlib
import io
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile as ZipArchive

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


@pytest.mark.parametrize("name", common.LISTS)
def test_lookup_uses_each_local_list(name):
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE prefixes (name VARCHAR, prefix BLOB)")
    prefix = hashlib.sha256(b"example.com/unsafe/page?test=1").digest()[:4]
    db.execute("INSERT INTO prefixes VALUES (?, ?)", [name, prefix])
    assert search.lookup("https://Sub.Example.COM/unsafe/page?test=1", db, PSL) == {
        "target": "https://Sub.Example.COM/unsafe/page?test=1", "status": "possible_match",
    }
    assert search.lookup("example.com", db, PSL) == {
        "target": "example.com", "status": "no_match",
    }
    db.close()


def test_url_expressions_follow_google_examples():
    assert set(search.url_expressions("http://a.b.com/1/2.html?param=1", PSL)) == {
        "a.b.com/1/2.html?param=1", "a.b.com/1/2.html", "a.b.com/", "a.b.com/1/",
        "b.com/1/2.html?param=1", "b.com/1/2.html", "b.com/", "b.com/1/",
    }
    assert set(search.url_expressions("http://1.2.3.4/1/", PSL)) == {
        "1.2.3.4/1/", "1.2.3.4/",
    }
    expressions = search.url_expressions("https://a.b.c.d.example.com/1/2/3/4/5?q=1", PSL)
    assert len(expressions) == 30
    assert "example.com/1/2/3/" in expressions
    assert "example.com/1/2/3/4/" not in expressions


@pytest.mark.parametrize(("target", "expected"), [
    ("HTTP://USER:pass@WWW.Example.COM:8080/a//b/../c?x=1//2#fragment",
     "www.example.com/a/c?x=1//2"),
    ("http://example.com/%25%32%35", "example.com/%25"),
    ("http://example.com/a%2F.%2Fb/../c?x=%2525", "example.com/a/c?x=%25"),
    ("http://example.com/q?", "example.com/q?"),
    ("http://example.com/ab%23cd", "example.com/ab%23cd"),
    ("http://%31%36%38%2e%31%38%38%2e%39%39%2e%32%36/%2E%73%65%63%75%72%65/",
     "168.188.99.26/.secure/"),
    ("http://3279880203/blah", "195.127.0.11/blah"),
    ("http://0300.0250.1.1/", "192.168.1.1/"),
    ("http://0xc0a80101/", "192.168.1.1/"),
    ("2001:0db8:0:0::1", "[2001:db8::1]/"),
    ("http://[::ffff:192.0.2.1]/a", "192.0.2.1/a"),
    ("http://[64:ff9b::c000:201]/a", "192.0.2.1/a"),
    ("https://BÜCHER.com/a/../b", "xn--bcher-kva.com/b"),
    ("example.com", "example.com/"),
])
def test_target_canonicalization(target, expected):
    assert expected in search.url_expressions(target, PSL)


@pytest.mark.parametrize("target", [
    "ftp://example.com/", "http://", "256.256.256.256", "http://[fe80::1%25eth0]/", 123,
    "https://example.com%2fother.com/", "https://example.com\\@other.com/",
])
def test_invalid_target_is_rejected(target):
    with pytest.raises(ValueError):
        search.url_expressions(target, PSL)


@pytest.mark.parametrize(("age", "stale"), [(1799, False), (1800, True), (86400, True)])
def test_handler_searches_stale_database_with_warning(monkeypatch, age, stale):
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE lists (name VARCHAR, updated DOUBLE, complete BOOLEAN)")
    db.execute("CREATE TABLE settings (name VARCHAR, value VARCHAR)")
    db.execute("CREATE TABLE prefixes (name VARCHAR, prefix BLOB)")
    for name in common.LISTS:
        db.execute("INSERT INTO lists VALUES (?, ?, true)", [
            name, 1000 if name == common.LISTS[0] else 1100,
        ])
    db.execute("INSERT INTO settings VALUES ('psl', ?)", [PSL])
    db.execute("INSERT INTO prefixes VALUES ('se-4b', ?)",
               [hashlib.sha256(b"example.com/").digest()[:4]])
    monkeypatch.setattr(search, "open_database", lambda: db)
    monkeypatch.setattr(search.time, "time", lambda: 1000 + age)
    response = search.handler({"targets": ["example.com", "unrelated.org"]}, None)
    assert response["results"] == [
        {"target": "example.com", "status": "possible_match"},
        {"target": "unrelated.org", "status": "no_match"},
    ]
    assert response["database_dated"] == "1970-01-01T00:16:40Z"
    if stale:
        assert response["warning"] == "Database is at least 30 minutes old"
    else:
        assert "warning" not in response


def test_handler_rejects_incomplete_database(monkeypatch):
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE lists (name VARCHAR, updated DOUBLE, complete BOOLEAN)")
    for name in common.LISTS:
        db.execute("INSERT INTO lists VALUES (?, ?, ?)", [name, 1000, name != common.LISTS[0]])
    monkeypatch.setattr(search, "open_database", lambda: db)
    response = search.handler({"target": "example.com"}, None)
    assert response == {"results": [{
        "target": "example.com", "status": "unknown", "reason": "Lookup unavailable",
    }]}


def test_handler_accepts_up_to_100_targets(monkeypatch):
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE lists (name VARCHAR, updated DOUBLE, complete BOOLEAN)")
    db.execute("CREATE TABLE settings (name VARCHAR, value VARCHAR)")
    db.execute("CREATE TABLE prefixes (name VARCHAR, prefix BLOB)")
    for name in common.LISTS:
        db.execute("INSERT INTO lists VALUES (?, ?, true)", [name, 1000])
    db.execute("INSERT INTO settings VALUES ('psl', ?)", [PSL])
    monkeypatch.setattr(search, "open_database", lambda: db)
    monkeypatch.setattr(search.time, "time", lambda: 1001)
    targets = [f"{number}.example.com" for number in range(100)]
    response = search.handler({"targets": targets}, None)
    assert response["results"] == [
        {"target": target, "status": "no_match"} for target in targets
    ]
    with pytest.raises(ValueError, match="1 to 100"):
        search.handler({"targets": targets + ["extra.example.com"]}, None)


def test_handler_returns_local_results_without_external_calls(monkeypatch):
    db = duckdb.connect(":memory:")
    db.execute("CREATE TABLE lists (name VARCHAR, updated DOUBLE, complete BOOLEAN)")
    db.execute("CREATE TABLE settings (name VARCHAR, value VARCHAR)")
    db.execute("CREATE TABLE prefixes (name VARCHAR, prefix BLOB)")
    for name in common.LISTS:
        db.execute("INSERT INTO lists VALUES (?, ?, true)", [name, 1000])
    db.execute("INSERT INTO settings VALUES ('psl', ?)", [PSL])
    db.execute("INSERT INTO prefixes VALUES ('se-4b', ?)",
               [hashlib.sha256(b"example.com/").digest()[:4]])
    db.execute("INSERT INTO prefixes VALUES ('mw-4b', ?)",
               [hashlib.sha256(b"192.0.2.1/bad?x=1").digest()[:4]])
    monkeypatch.setattr(search, "open_database", lambda: db)
    monkeypatch.setattr(search.time, "time", lambda: 1001)

    def forbidden(*args, **kwargs):
        raise AssertionError("Search must not call an external service")

    monkeypatch.setattr(common.boto3, "client", forbidden)
    monkeypatch.setattr(common.boto3, "resource", forbidden)
    monkeypatch.setattr(common.urllib.request, "urlopen", forbidden)
    response = search.handler({"targets": [
        "sub.example.com", "https://192.0.2.1/bad?x=1", "192.0.2.1", "co.uk",
    ]}, None)
    assert response == {
        "results": [
            {"target": "sub.example.com", "status": "possible_match"},
            {"target": "https://192.0.2.1/bad?x=1", "status": "possible_match"},
            {"target": "192.0.2.1", "status": "no_match"},
            {"target": "co.uk", "status": "unknown", "reason": "Domain must include a registrable name"},
        ],
        "database_dated": "1970-01-01T00:16:40Z",
    }


def test_downloader_persists_each_list_and_respects_wait(tmp_path, monkeypatch):
    database = tmp_path / "work.duckdb"
    stored = tmp_path / "stored.duckdb"
    working = tmp_path / "working.duckdb"
    monkeypatch.setattr(download, "DB_PATH", str(database))
    monkeypatch.setattr(download, "DATA_DIR", str(tmp_path))
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setenv("STATE_TABLE", "test-state")
    downloads = []
    publications = []

    class S3:
        def download_file(self, bucket, key, path):
            downloads.append(key)
            source = stored if key == common.DB_KEY else working
            if not source.exists():
                raise ClientError({"Error": {"Code": "404", "Message": "missing"}}, "HeadObject")
            shutil.copyfile(source, path)

        def upload_file(self, path, bucket, key):
            destination = stored if key == common.DB_KEY else working
            shutil.copyfile(path, destination)
            if key == common.DB_KEY:
                with duckdb.connect(str(destination), read_only=True) as snapshot:
                    publications.append(snapshot.execute(
                        "SELECT count(*) FROM lists WHERE complete"
                    ).fetchone()[0])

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
    rollouts = []
    monkeypatch.setattr(download, "publish_searches", lambda s3: rollouts.append(stored.read_bytes()))
    monkeypatch.setattr(download.time, "time", lambda: 1000)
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
    assert publications == [len(common.LISTS)]
    assert downloads == [download.WORKING_DB_KEY, common.DB_KEY]

    last_good = stored.read_bytes()
    table.items[common.LISTS[0]]["until"] = 0

    def incomplete_request(method, params, key):
        return {"hashLists": [{
            "name": common.LISTS[0], "version": "incomplete",
            "additionsFourBytes": {"firstValue": 2},
            "sha256Checksum": digest([(2).to_bytes(4, "big")]),
        }]}

    monkeypatch.setattr(download, "google_request", incomplete_request)
    remaining = iter([900000, 0])
    one_update = SimpleNamespace(get_remaining_time_in_millis=lambda: next(remaining))
    assert download.handler({}, one_update) == {"status": "ok"}
    assert stored.read_bytes() == last_good
    assert publications == [len(common.LISTS)]
    with duckdb.connect(str(working), read_only=True) as snapshot:
        assert snapshot.execute("SELECT version, complete FROM lists WHERE name=?",
                                [common.LISTS[0]]).fetchone() == ("incomplete", False)

    database.unlink()

    def finish_request(method, params, key):
        assert ("version", "incomplete") in params
        return {"hashLists": [{
            "name": common.LISTS[0], "version": "complete", "partialUpdate": True,
            "minimumWaitDuration": "300s",
            "sha256Checksum": digest([(2).to_bytes(4, "big")]),
        }]}

    monkeypatch.setattr(download, "google_request", finish_request)
    assert download.handler({}, context) == {"status": "ok"}
    assert publications == [len(common.LISTS), len(common.LISTS)]
    assert downloads[-2:] == [download.WORKING_DB_KEY, download.WORKING_DB_KEY]
    with duckdb.connect(str(stored), read_only=True) as snapshot:
        assert snapshot.execute("SELECT version, complete FROM lists WHERE name=?",
                                [common.LISTS[0]]).fetchone() == ("complete", True)
        assert snapshot.execute("SELECT prefix FROM prefixes WHERE name=?",
                                [common.LISTS[0]]).fetchone() == ((2).to_bytes(4, "big"),)

    last_good = stored.read_bytes()
    last_working = working.read_bytes()
    table.items[common.LISTS[0]]["until"] = 0

    def bad_checksum_request(method, params, key):
        return {"hashLists": [{
            "name": common.LISTS[0], "version": "bad", "minimumWaitDuration": "300s",
            "additionsFourBytes": {"firstValue": 3},
            "sha256Checksum": digest([(2).to_bytes(4, "big")]),
        }]}

    monkeypatch.setattr(download, "google_request", bad_checksum_request)
    with pytest.raises(ValueError, match="Checksum mismatch"):
        download.handler({}, context)
    assert stored.read_bytes() == last_good
    assert working.read_bytes() == last_working
    assert len(rollouts) == 2


@pytest.fixture
def publication_database(tmp_path, monkeypatch):
    monkeypatch.setattr(download, "DATA_DIR", str(tmp_path))
    monkeypatch.setenv("BUCKET", "test-bucket")
    database = tmp_path / "complete.duckdb"
    with duckdb.connect(str(database)) as db:
        db.execute("CREATE TABLE lists (name VARCHAR, complete BOOLEAN)")
        db.execute("CREATE TABLE settings (name VARCHAR, value VARCHAR)")
        for name in common.LISTS:
            db.execute("INSERT INTO lists VALUES (?, true)", [name])
        db.execute("INSERT INTO settings VALUES ('psl', ?)", [PSL])
    return database


def test_publisher_bundles_database_and_retries_failed_region(publication_database, monkeypatch):
    class S3:
        def download_file(self, bucket, key, path):
            assert key == common.DB_KEY
            shutil.copyfile(publication_database, path)

    clients = {}
    updates = []

    class Lambda:
        def __init__(self, region):
            self.region = region
            self.configuration = {"LastUpdateStatus": "Successful", "CodeSha256": "old"}
            self.fail = region == "us-east-2"

        def get_waiter(self, name):
            return SimpleNamespace(wait=lambda **kwargs: None)

        def get_function_configuration(self, **kwargs):
            return self.configuration

        def update_function_code(self, FunctionName, ZipFile):
            assert FunctionName == "gsbcache-search"
            if self.fail:
                self.fail = False
                raise ClientError({"Error": {"Code": "ResourceConflictException"}}, "UpdateFunctionCode")
            with ZipArchive(io.BytesIO(ZipFile)) as archive:
                assert set(archive.namelist()) == {"search.py", "common.py", common.DB_KEY}
                assert archive.read(common.DB_KEY) == publication_database.read_bytes()
                assert archive.read("search.py") == Path(search.__file__).read_bytes()
            self.configuration["CodeSha256"] = base64.b64encode(hashlib.sha256(ZipFile).digest()).decode()
            updates.append(self.region)

    for region in download.REGIONS:
        clients[region] = Lambda(region)
    monkeypatch.setattr(download.boto3, "client", lambda service, region_name: clients[region_name])
    with pytest.raises(RuntimeError, match="us-east-2"):
        download.publish_searches(S3())
    assert updates == ["us-east-1", "us-west-2"]
    download.publish_searches(S3())
    assert updates == ["us-east-1", "us-west-2", "us-east-2"]
    assert len({client.configuration["CodeSha256"] for client in clients.values()}) == 1


def test_publisher_rejects_incomplete_snapshot(publication_database, monkeypatch):
    with duckdb.connect(str(publication_database)) as db:
        db.execute("UPDATE lists SET complete=false WHERE name=?", [common.LISTS[0]])

    def forbidden(*args, **kwargs):
        raise AssertionError("Incomplete snapshots must not update Lambda")

    monkeypatch.setattr(download.boto3, "client", forbidden)
    s3 = SimpleNamespace(download_file=lambda bucket, key, path: shutil.copyfile(publication_database, path))
    with pytest.raises(ValueError, match="incomplete"):
        download.publish_searches(s3)


def test_search_opens_bundled_database_without_aws(publication_database, monkeypatch):
    monkeypatch.setattr(search, "__file__", str(publication_database.with_name("search.py")))
    shutil.copyfile(publication_database, publication_database.with_name(common.DB_KEY))

    def forbidden(*args, **kwargs):
        raise AssertionError("Search must not call AWS")

    monkeypatch.setattr(common.boto3, "client", forbidden)
    with search.open_database() as db:
        assert db.execute("SELECT count(*) FROM lists WHERE complete").fetchone()[0] == len(common.LISTS)


@pytest.mark.parametrize("force", [False, True])
def test_failed_publication_remains_pending_during_google_backoff(monkeypatch, force):
    monkeypatch.setenv("STATE_TABLE", "test-state")
    monkeypatch.setattr(download.time, "time", lambda: 1000)
    items = {"backoff": {"name": "backoff", "until": 2000}}
    if not force:
        items["publication"] = {"name": "publication"}
    table = SimpleNamespace(
        scan=lambda **kwargs: {"Items": list(items.values())},
        delete_item=lambda Key: items.pop(Key["name"], None),
        put_item=lambda Item: items.update({Item["name"]: Item}),
    )
    monkeypatch.setattr(download.boto3, "client", lambda *args, **kwargs: object())
    monkeypatch.setattr(download.boto3, "resource", lambda *args, **kwargs: SimpleNamespace(Table=lambda _: table))
    attempts = []

    def publish(s3):
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("Regional rollout failed")

    monkeypatch.setattr(download, "publish_searches", publish)
    context = SimpleNamespace(get_remaining_time_in_millis=lambda: 900000)
    with pytest.raises(RuntimeError, match="rollout failed"):
        download.handler({"publish": True} if force else {}, context)
    assert "publication" in items
    assert download.handler({}, context) == {"status": "ok"}
    assert "publication" not in items
    assert len(attempts) == 2

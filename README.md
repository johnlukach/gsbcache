# Google Safe Browsing cache

The us-east-2 downloader maintains the five Google Safe Browsing v5 threat
lists in a DuckDB file in S3. Regional `gsbcache-search` functions in
us-east-1, us-east-2 and us-west-2 use a copy bundled in their deployment ZIP
and permit direct invocation
by the accounts in the regional `/account/agent` and `/account/beta` SSM
parameters. The caller also needs `lambda:InvokeFunction` permission.

The functions use the regional StackSets Python 3.15 ARM64 `duckdb.zip` Lambda
layer. The downloader verifies list checksums, persists versions, honors
Google's minimum wait durations,
and requests full lists again after checksum failures. It requests up to
250,000 entries per update and persists progress in `working.duckdb`. Only
snapshots with all five lists complete are published as `database.duckdb`.
Incomplete updates leave the last complete searchable snapshot unchanged.
The Public Suffix List is refreshed at most weekly during an update.
After an update run publishes a complete snapshot, the downloader bundles it
with the search code and updates all three regional functions directly.
Failed regional rollouts remain pending and are retried on subsequent runs.
Functions continue serving their previous package until an update succeeds.

## Direct invocation

```json
{"targets":["example.com","192.0.2.1","https://sub.example.co.uk/path?query=1"]}
```

`target` may be used for a single value instead; `targets` accepts 1-100
domains, IP addresses, or HTTP(S) URLs in any combination. The response has a
`results` array containing each `target` and a `status`: `possible_match`,
`no_match`, or `unknown`. `possible_match` means an unconfirmed hash-prefix
match, which can be a false positive; do not use it to block or label a target
unsafe. `unknown` is returned if no complete snapshot is available or a lookup
cannot be completed. Invalid targets receive an `unknown` result with a reason.

```json
{
  "results": [
    {"target": "example.com", "status": "no_match"},
    {"target": "192.0.2.1", "status": "no_match"},
    {"target": "https://sub.example.co.uk/path?query=1", "status": "possible_match"}
  ],
  "database_dated": "2026-12-25T21:00:00Z"
}
```

`database_dated` is the oldest list update time in UTC and is present when the
database is usable. Results retain the order of the input. If any list is at
least 30 minutes old, the search still runs and the response also includes
`"warning": "Database is at least 30 minutes old"`. Stale results may miss
new threats. Targets in a batch are processed sequentially, subject to the
function's 30-second timeout. Concurrent invocations share the regional
account's unreserved Lambda concurrency.

URLs are checked using Google's [host and path expressions](https://developers.google.com/safe-browsing/reference/URLs.and.Hashing),
including the query string. A domain or IP address is checked at its root path;
it does not enumerate child subdomains or other paths. Searches use only local
hash prefixes and never call Google for confirmation. `no_match` does not mean
the target is necessarily safe. The downloader still calls Google to update the
lists. The tests use synthetic prefixes to exercise each list independently.

Google's [safe testing links](https://testsafebrowsing.appspot.com/) include
the following URLs. In a snapshot checked on 2026-12-25, their prefixes matched
all five lists:

| Test URL | Matching lists in that snapshot |
| --- | --- |
| `http://testsafebrowsing.appspot.com/s/phishing.html` | `se-4b` |
| `http://testsafebrowsing.appspot.com/s/malware.html` | `mw-4b`, `pha-4b` |
| `http://testsafebrowsing.appspot.com/s/unwanted.html` | `uws-4b`, `uwsa-4b` |

These are prefix matches, not confirmations, and Google can change its lists.
Search responses do not identify which lists matched.

Google's [terms](https://developers.google.com/safe-browsing/terms) restrict
commercial use, require attribution and notices for user-facing warnings, and
limit the age of data used for enforcement. Prefix matches do not include
confirmed threat details or attributes such as `CANARY` and `FRAME_ONLY`.

## Deployment

Prerequisites: the `lukach` CDK bootstrap in all three regions, each regional
`packages-<use1|use2|usw2>-lukach-io` bucket with the ARM64 Python 3.15
`python3.15/duckdb.zip`, regional agent and beta account parameters, and an
available GitHub CodeConnections connection. Install `requirements.txt` and
`requirements-dev.txt` and run `python -m pytest -q`.

Deploy with the `gsb` AWS profile, substituting the existing connection ARN:

```bash
cdk deploy --profile gsb --all \
  --parameters 'GsbAutomation:GitHubConnectionArn=<connection-arn>'
```

The `gsbcache` Secrets Manager secret is created in us-east-2, encrypted using
the AWS-managed Secrets Manager KMS key. Its initial value is `{}`. In the AWS
console, replace it with JSON of the form `{"key":"YOUR_API_KEY"}`; do not put
the API key in source control or chat. The updater schedule is **disabled**
until the key is present. Enable it by deploying:

```bash
cdk deploy GsbDownload --profile gsb \
  --parameters 'GsbDownload:ScheduleState=ENABLED'
```

After deploying search code, bundle the current complete database into all
three functions without requesting any Google updates:

```bash
aws lambda invoke --profile gsb --region us-east-2 \
  --function-name gsbcache-download --cli-binary-format raw-in-base64-out \
  --payload '{"publish":true}' --cli-read-timeout 900 publication.json
```

Check for `FunctionError` and inspect the response. This requires an existing
complete `database.duckdb`. The GitHub workflow runs this step after deployment;
until the first package is published, searches return `unknown`.

The schedule runs every minute and the downloader only requests lists that are
due. When Google's minimum wait is close to 30 minutes, lookups can temporarily
include a stale-data warning while the next update completes. An interrupted request or a
network failure without an HTTP response can delay that list's next attempt by
up to 24 hours; searches warn when the data becomes stale. No
CloudWatch alarms are configured, so monitor downloader errors and database
freshness separately.

Once deployed, the
`GsbAutomation` stack output `GitHubRoleArn` must be
added as the repository's `ROLE` Actions secret. The CodeBuild runner and
workflow follow the geo deployment pattern. The connection's GitHub App needs
repository and webhook access.

The database, secret, and update state are retained if their stack is deleted.
Searches open the bundled `database.duckdb` read-only and do not access S3,
including on cold starts. The DuckDB software remains in the StackSet layer.
Only the downloader uses S3 and distributes the snapshot across regions.
Publication still has S3, Lambda, and potential transfer costs; packaging is
not guaranteed to be cheaper at low search volumes. Direct ZIP uploads are
limited to 50 MiB compressed, and Lambda's code-plus-layers size limit also
applies. Identical packages are skipped. Storage, Lambda, Secrets Manager,
DynamoDB, and request charges depend on database size and usage.

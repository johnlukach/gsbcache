# Google Safe Browsing cache

The us-east-2 downloader maintains the five Google Safe Browsing v5 threat
lists in a DuckDB file in S3. Regional `gsbcache-search` functions in
us-east-1, us-east-2 and us-west-2 read that file and permit direct invocation
by the accounts in the regional `/account/agent` and `/account/beta` SSM
parameters. The caller also needs `lambda:InvokeFunction` permission.

The downloader uses the regional StackSet `duckdb.zip` Lambda layer, verifies
list checksums, persists versions, honors Google's minimum wait durations,
and requests full lists again after checksum failures. Updates are limited to
250,000 entries at a time; an incomplete list is not used for lookups. The
Public Suffix List is refreshed weekly.

## Direct invocation

```json
{"domains":["example.com","sub.example.co.uk"]}
```

`domain` may be used for a single hostname instead. The response has a
`results` array containing each `domain` and a `status`: `unsafe`,
`no_match`, or `unknown`. A confirmed match also includes Google's threat
details. `unknown` is returned if data is incomplete or at least 30 minutes old,
or if a lookup cannot be completed. Invalid domains receive an `unknown` result
with a reason.

Only the hostname's root URL and Google's permitted parent-host expressions
are checked. This does **not** check arbitrary paths or enumerate child
subdomains. Hash-prefix matches are confirmed with Google; the per-execution
environment cache follows Google's response expiration, including negative
responses. `no_match` does not mean the domain is necessarily safe.
If Google returns an error to a full-hash request, a DynamoDB-backed backoff
coordinates retries across all three regions and honors `Retry-After`.

Google's [terms](https://developers.google.com/safe-browsing/terms) restrict
commercial use, require attribution and notices for user-facing warnings, and
limit the age of data used for enforcement. Consumers must also honor threat
attributes such as `CANARY` and `FRAME_ONLY`.

## Deployment

Prerequisites: the `lukach` CDK bootstrap in all three regions, each regional
`packages-<use1|use2|usw2>-lukach-io` bucket with the ARM64 Python 3.13
`duckdb.zip`, regional agent and beta account parameters, and an available
GitHub CodeConnections connection. Install `requirements.txt` and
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

The schedule runs every minute and the downloader only requests lists that are
due. Once deployed, the `GsbAutomation` stack output `GitHubRoleArn` must be
added as the repository's `ROLE` Actions secret. The CodeBuild runner and
workflow follow the geo deployment pattern. The connection's GitHub App needs
repository and webhook access.

The database, secret, and update state are retained if their stack is deleted.
Search functions in other regions read the us-east-2 S3 object; cold starts and
database changes can incur cross-region transfer costs. Storage, Lambda,
Secrets Manager, DynamoDB, and request charges depend on database size and
usage. No cost or freshness guarantee can be made until a live build is
measured.

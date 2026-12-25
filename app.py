#!/usr/bin/env python3
import os

os.environ.setdefault("JSII_RUNTIME_PACKAGE_CACHE_ROOT", os.path.expanduser("~/.jsii-package-cache"))

import aws_cdk as cdk

from gsbcache.gsbcache_stack import AutomationStack, DownloadStack, SearchStack


app = cdk.App()
account = os.environ.get("CDK_DEFAULT_ACCOUNT")
search_stacks = []
for region, abbreviation in (
    ("us-east-1", "use1"),
    ("us-east-2", "use2"),
    ("us-west-2", "usw2"),
):
    search_stacks.append(SearchStack(
        app,
        f"GsbSearch{abbreviation.upper()}",
        abbreviation=abbreviation,
        env=cdk.Environment(account=account, region=region),
        synthesizer=cdk.DefaultStackSynthesizer(qualifier="lukach"),
    ))

download = DownloadStack(
    app,
    "GsbDownload",
    env=cdk.Environment(account=account, region="us-east-2"),
    synthesizer=cdk.DefaultStackSynthesizer(qualifier="lukach"),
)
for search_stack in search_stacks:
    search_stack.add_dependency(download)

AutomationStack(
    app,
    "GsbAutomation",
    env=cdk.Environment(account=account, region="us-east-2"),
    synthesizer=cdk.DefaultStackSynthesizer(qualifier="lukach"),
)

cdk.Tags.of(app).add("Alias", "gsbcache")
cdk.Tags.of(app).add("GitHub", "https://github.com/johnlukach/gsbcache")
cdk.Tags.of(app).add("Org", "lukach.io")
app.synth()

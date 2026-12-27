import aws_cdk as cdk
from aws_cdk import assertions

from gsbcache.gsbcache_stack import AutomationStack, DownloadStack, SearchStack


def test_functions_use_python315_arm64_stacksets_layer():
    app = cdk.App()
    stacks = [
        (DownloadStack(app, "Download", env=cdk.Environment(account="123456789012", region="us-east-2")),
         "download", "use2"),
        *[
            (SearchStack(app, f"Search{abbreviation}", abbreviation=abbreviation,
                         env=cdk.Environment(account="123456789012", region=region)),
             "search", abbreviation)
            for region, abbreviation in (
                ("us-east-1", "use1"),
                ("us-east-2", "use2"),
                ("us-west-2", "usw2"),
            )
        ],
    ]
    for stack, name, abbreviation in stacks:
        template = assertions.Template.from_stack(stack)
        layer_id = next(iter(template.find_resources("AWS::Lambda::LayerVersion")))
        template.has_resource_properties("AWS::Lambda::Function", {
            "FunctionName": f"gsbcache-{name}",
            "Runtime": "python3.15",
            "Architectures": ["arm64"],
            "Layers": [{"Ref": layer_id}],
        })
        template.has_resource_properties("AWS::Lambda::LayerVersion", {
            "Content": {
                "S3Bucket": f"packages-{abbreviation}-lukach-io",
                "S3Key": "python3.15/duckdb.zip",
            },
            "CompatibleRuntimes": ["python3.15"],
            "CompatibleArchitectures": ["arm64"],
        })


def test_download_resources_and_disabled_schedule():
    app = cdk.App()
    stack = DownloadStack(app, "Download", env=cdk.Environment(account="123456789012", region="us-east-2"))
    template = assertions.Template.from_stack(stack)
    template.has_parameter("ScheduleState", {"Default": "DISABLED"})
    template.has_resource_properties("AWS::Events::Rule", {"State": {"Ref": "ScheduleState"}})
    template.has_resource_properties("AWS::SecretsManager::Secret", {"Name": "gsbcache"})
    template.has_resource_properties("AWS::Lambda::Function", {"FunctionName": "gsbcache-download"})
    template.resource_count_is("AWS::DynamoDB::Table", 1)
    policies = template.find_resources("AWS::IAM::Policy")
    download_policy = next(resource for resource in policies.values()
                           if resource["Properties"]["PolicyName"].startswith("DownloadServiceRole"))
    statements = download_policy["Properties"]["PolicyDocument"]["Statement"]
    updater_statement = next(statement for statement in statements
                             if statement["Action"] == [
                                 "lambda:GetFunction",
                                 "lambda:GetFunctionConfiguration",
                                 "lambda:UpdateFunctionCode",
                             ])
    assert updater_statement["Resource"] == [
        {"Fn::Join": ["", [
            "arn:",
            {"Ref": "AWS::Partition"},
            f":lambda:{region}:123456789012:function:gsbcache-search",
        ]]}
        for region in ("us-east-1", "us-east-2", "us-west-2")
    ]


def test_regional_direct_invoke_permissions():
    app = cdk.App()
    stack = SearchStack(app, "Search", abbreviation="use1",
                        env=cdk.Environment(account="123456789012", region="us-east-1"))
    template = assertions.Template.from_stack(stack)
    template.has_resource_properties("AWS::Lambda::Function", {"FunctionName": "gsbcache-search"})
    template.resource_count_is("AWS::Lambda::Permission", 2)
    functions = template.find_resources("AWS::Lambda::Function")
    search = next(resource for resource in functions.values()
                  if resource["Properties"].get("FunctionName") == "gsbcache-search")
    assert "Environment" not in search["Properties"]
    policies = template.find_resources("AWS::IAM::Policy")
    assert not any(resource["Properties"]["PolicyName"].startswith("SearchServiceRole")
                   for resource in policies.values())


def test_automation_uses_immutable_repository_identity():
    app = cdk.App()
    stack = AutomationStack(app, "Automation",
                            env=cdk.Environment(account="123456789012", region="us-east-2"))
    template = assertions.Template.from_stack(stack)
    template.has_resource_properties("AWS::IAM::Role", {
        "AssumeRolePolicyDocument": {"Statement": assertions.Match.array_with([
            assertions.Match.object_like({
                "Condition": {"StringEquals": assertions.Match.object_like({
                    "token.actions.githubusercontent.com:sub":
                        "repo:johnlukach@371050659/gsbcache@818993403:ref:refs/heads/main",
                })}
            })
        ])}
    })
    template.has_resource_properties("AWS::IAM::Role", {
        "Policies": assertions.Match.array_with([
            assertions.Match.object_like({"PolicyName": "Connection"})
        ])
    })

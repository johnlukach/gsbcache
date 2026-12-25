import aws_cdk as cdk
from aws_cdk import assertions

from gsbcache.gsbcache_stack import AutomationStack, DownloadStack, SearchStack


def test_download_resources_and_disabled_schedule():
    app = cdk.App()
    stack = DownloadStack(app, "Download", env=cdk.Environment(account="123456789012", region="us-east-2"))
    template = assertions.Template.from_stack(stack)
    template.has_parameter("ScheduleState", {"Default": "DISABLED"})
    template.has_resource_properties("AWS::Events::Rule", {"State": {"Ref": "ScheduleState"}})
    template.has_resource_properties("AWS::SecretsManager::Secret", {"Name": "gsbcache"})
    template.has_resource_properties("AWS::Lambda::Function", {"FunctionName": "gsbcache-download"})


def test_regional_direct_invoke_permissions():
    app = cdk.App()
    stack = SearchStack(app, "Search", abbreviation="use1",
                        env=cdk.Environment(account="123456789012", region="us-east-1"))
    template = assertions.Template.from_stack(stack)
    template.has_resource_properties("AWS::Lambda::Function", {"FunctionName": "gsbcache-search"})
    template.resource_count_is("AWS::Lambda::Permission", 2)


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

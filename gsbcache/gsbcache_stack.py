from aws_cdk import (
    CfnOutput,
    CfnParameter,
    Duration,
    RemovalPolicy,
    SecretValue,
    Size,
    Stack,
    aws_dynamodb as dynamodb,
    aws_codebuild as codebuild,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
    aws_s3 as s3,
    aws_secretsmanager as secrets,
    aws_ssm as ssm,
)
from constructs import Construct


def duckdb_layer(stack, abbreviation):
    bucket = s3.Bucket.from_bucket_name(
        stack, "Packages", f"packages-{abbreviation}-lukach-io"
    )
    return lambda_.LayerVersion(
        stack,
        "DuckDB",
        description=f"DuckDB package deployment {datetime.now(UTC):%Y-%m-%d}",
        code=lambda_.Code.from_bucket(bucket, "duckdb.zip"),
        compatible_runtimes=[lambda_.Runtime.PYTHON_3_13],
        compatible_architectures=[lambda_.Architecture.ARM_64],
    )


def function(stack, name, handler, abbreviation, **kwargs):
    return lambda_.Function(
        stack,
        name,
        function_name=f"gsbcache-{name.lower()}",
        runtime=lambda_.Runtime.PYTHON_3_13,
        architecture=lambda_.Architecture.ARM_64,
        code=lambda_.Code.from_asset("lambda", exclude=["__pycache__", "*.pyc"]),
        handler=handler,
        layers=[duckdb_layer(stack, abbreviation)],
        log_retention=logs.RetentionDays.ONE_WEEK,
        **kwargs,
    )


class DownloadStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        bucket = s3.Bucket(
            self,
            "Database",
            bucket_name=f"gsbcache-{self.account}-use2",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=RemovalPolicy.RETAIN,
        )
        secret = secrets.Secret(
            self,
            "ApiKey",
            secret_name="gsbcache",
            secret_string_value=SecretValue.unsafe_plain_text("{}"),
            removal_policy=RemovalPolicy.RETAIN,
        )
        state = dynamodb.Table(
            self,
            "State",
            partition_key=dynamodb.Attribute(
                name="name", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.RETAIN,
        )
        dynamodb.Table(
            self,
            "SearchBackoff",
            table_name="gsbcache-search-backoff",
            partition_key=dynamodb.Attribute(
                name="name", type=dynamodb.AttributeType.STRING
            ),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.RETAIN,
        )
        updater = function(
            self,
            "Download",
            "download.handler",
            "use2",
            timeout=Duration.minutes(15),
            memory_size=4096,
            ephemeral_storage_size=Size.gibibytes(10),
            reserved_concurrent_executions=1,
            environment={
                "BUCKET": bucket.bucket_name,
                "SECRET": secret.secret_arn,
                "STATE_TABLE": state.table_name,
            },
        )
        bucket.grant_read_write(updater)
        secret.grant_read(updater)
        state.grant_read_write_data(updater)
        schedule_state = CfnParameter(
            self, "ScheduleState",
            type="String",
            default="DISABLED",
            allowed_values=["ENABLED", "DISABLED"],
            description="Enable only after adding the Google API key to the secret",
        )
        rule = events.Rule(
            self,
            "Schedule",
            rule_name="gsbcache-update",
            schedule=events.Schedule.rate(Duration.minutes(1)),
            enabled=False,
            targets=[targets.LambdaFunction(updater, retry_attempts=0)],
        )
        rule.node.default_child.state = schedule_state.value_as_string


class SearchStack(Stack):
    def __init__(
        self, scope: Construct, construct_id: str, *, abbreviation: str, **kwargs
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        bucket_name = f"gsbcache-{self.account}-use2"
        search = function(
            self,
            "Search",
            "search.handler",
            abbreviation,
            timeout=Duration.seconds(30),
            memory_size=1024,
            ephemeral_storage_size=Size.gibibytes(10),
            environment={
                "BUCKET": bucket_name,
                "SECRET": "gsbcache",
                "BACKOFF_TABLE": "gsbcache-search-backoff",
            },
        )
        search.add_to_role_policy(iam.PolicyStatement(
            actions=["s3:GetObject"],
            resources=[f"arn:{self.partition}:s3:::{bucket_name}/*"],
        ))
        search.add_to_role_policy(iam.PolicyStatement(
            actions=["secretsmanager:GetSecretValue"],
            resources=[
                f"arn:{self.partition}:secretsmanager:us-east-2:{self.account}:secret:gsbcache-??????"
            ],
        ))
        search.add_to_role_policy(iam.PolicyStatement(
            actions=["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"],
            resources=[
                f"arn:{self.partition}:dynamodb:us-east-2:{self.account}:table/gsbcache-search-backoff"
            ],
        ))
        for name in ("agent", "beta"):
            account = ssm.StringParameter.value_for_string_parameter(
                self, f"/account/{name}"
            )
            search.grant_invoke(iam.AccountPrincipal(account))


class AutomationStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        connection = CfnParameter(
            self, "GitHubConnectionArn",
            type="String",
            description="Available GitHub CodeConnections connection ARN",
        )
        runner_role = iam.Role(
            self,
            "RunnerRole",
            assumed_by=iam.ServicePrincipal("codebuild.amazonaws.com"),
            inline_policies={"Connection": iam.PolicyDocument(statements=[
                iam.PolicyStatement(
                    actions=[
                        "codeconnections:GetConnection",
                        "codeconnections:GetConnectionToken",
                        "codeconnections:UseConnection",
                    ],
                    resources=[connection.value_as_string],
                )
            ])},
        )
        runner = codebuild.Project(
            self,
            "Runner",
            project_name="gsbcache",
            role=runner_role,
            source=codebuild.Source.git_hub(
                owner="johnlukach",
                repo="gsbcache",
                webhook=True,
                report_build_status=False,
                webhook_filters=[
                    codebuild.FilterGroup.in_event_of(codebuild.EventAction.WORKFLOW_JOB_QUEUED)
                ],
            ),
            environment=codebuild.BuildEnvironment(
                build_image=codebuild.LinuxBuildImage.STANDARD_7_0,
            ),
        )
        runner.node.default_child.add_property_override("Source.Auth", {
            "Type": "CODECONNECTIONS",
            "Resource": connection.value_as_string,
        })
        provider = iam.OpenIdConnectProvider(
            self, "GitHubProvider",
            url="https://token.actions.githubusercontent.com",
            client_ids=["sts.amazonaws.com"],
        )
        deploy_role = iam.Role(
            self,
            "GitHubDeployRole",
            assumed_by=iam.WebIdentityPrincipal(
                provider.open_id_connect_provider_arn,
                conditions={"StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub": (
                        "repo:johnlukach@371050659/gsbcache@818993403:ref:refs/heads/main"
                    ),
                }},
            ),
            managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess")],
        )
        deploy_role.add_to_policy(iam.PolicyStatement(
            actions=["sts:AssumeRole"],
            resources=[
                f"arn:{self.partition}:iam::{self.account}:role/cdk-lukach-*-role-{self.account}-*"
            ],
        ))
        CfnOutput(self, "GitHubRoleArn", value=deploy_role.role_arn)
from datetime import UTC, datetime


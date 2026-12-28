# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare shipped data with the local copies of the public logs."""

import gzip
import hashlib
import json
import os
from pathlib import Path

import pytest

from hournull.intake.context import records
from hournull.intake.datasets import load_manifests

DATA = Path(__file__).parents[2] / "src/hournull/data"


def test_profiles(monkeypatch):
    monkeypatch.delenv("HOURNULL_PATH", raising=False)
    manifests = {m.name: m for m in load_manifests()}
    bots, aws = manifests["botsv1"], manifests["invictus-aws"]
    assert bots.datasets("default") == ("botsv1",)
    assert bots.datasets("windows-security") == ("botsv1", "botsv1-winsec")
    assert aws.datasets("windows-security") == ("invictus-aws",)
    assert set(bots.sources("default")) < set(bots.sources("windows-security"))


@pytest.fixture
def cache(monkeypatch):
    monkeypatch.delenv("HOURNULL_PATH", raising=False)
    if not os.environ.get("HOURNULL_TEST_DATA"):
        pytest.skip("Set HOURNULL_TEST_DATA to the folder that hournull datasets fetch fills.")
    return Path(os.environ["HOURNULL_TEST_DATA"])


@pytest.mark.slow
def test_pins(cache):
    for manifest in load_manifests():
        for source in manifest.files:
            path = cache / source.dataset / source.url.rsplit("/", 1)[1]
            assert path.stat().st_size == source.bytes
            with path.open("rb") as stream:
                assert hashlib.file_digest(stream, "sha256").hexdigest() == source.sha256, path


def _iis(cache):
    with gzip.open(cache / "botsv1/botsv1.iis.json.gz") as stream:
        for line in stream:
            result = json.loads(line).get("result")
            if result and result["_raw"].startswith("2016-"):
                yield result["host"], result["_raw"].split()[2]


def _bots(cache):
    import re
    from collections import defaultdict

    folder = cache / "botsv1"
    addresses = defaultdict(set)
    roles = defaultdict(set)
    labels = set()
    with gzip.open(next(folder.glob("*Sysmon*.gz"))) as stream:
        for line in stream:
            result = json.loads(line).get("result")
            if not result:
                continue
            host = result["host"]
            labels.add(host)
            raw = result["_raw"]
            if "SourceIp" not in raw:
                continue
            fields = dict(re.findall(r"<Data Name='(\w+)'>([^<]*)<", raw))
            for side in ("Source", "Destination"):
                label = fields[side + "Hostname"].partition(".")[0].lower()
                ip = fields[side + "Ip"]
                if label and ip.startswith("192.168."):
                    addresses[label].add(ip)
            port = fields["DestinationPort"]
            image = fields["Image"].split("\\")[-1]
            if port == "445" and fields["Initiated"] == "true":
                roles[host].add("Windows SMB client")
            if port == "123" and fields["Initiated"] == "true":
                roles[host].add("Windows time client")
            if image == "dns.exe" and port == "53":
                roles[host].add("Windows DNS forwarder")
            if image == "Microsoft.ActiveDirectory.WebServices.exe" and port == "389":
                roles[host].add("Directory")
            if image == "explorer.exe":
                roles[host].add("Windows desktop running Explorer")
            if image == "OneDrive.exe":
                roles[host].add("OneDrive client")
    for host, _ in set(_iis(cache)):
        roles[host].add("IIS web server")
    for host in labels:
        ips = addresses[host]
        if {"Directory", "Windows DNS forwarder"} <= roles[host]:
            roles[host].add("Active Directory and DNS server")
        yield host, next(iter(ips)) if len(ips) == 1 else None, roles[host]

    def first(name):
        with gzip.open(folder / f"botsv1.{name}.json.gz") as stream:
            return json.loads(next(stream))["result"]

    firewall = first("fgt_utm")
    yield firewall["dvc"], firewall["host"], {"Fortigate firewall"}
    sensor = first("suricata")
    yield sensor["host"].partition(".")[0].lower(), None, {"Suricata network sensor"}
    http = first("stream-http")
    yield json.loads(http["_raw"])["capture_hostname"], None, {"HTTP capture host"}
    yield http["host"], None, {"Stream event collector"}
    yield http["splunk_server"].partition(".")[0].lower(), None, {"Splunk search server"}


def _aws(cache):
    for path in (cache / "invictus-aws").glob("*.json"):
        for event in json.loads(path.read_bytes())["Records"]:
            if event.get("errorCode"):
                continue
            action = event["eventName"]
            response = event.get("responseElements") or {}
            request = event.get("requestParameters") or {}
            if action == "RunInstances":
                for item in response["instancesSet"]["items"]:
                    yield item["instanceId"], item["privateIpAddress"], {"EC2 instance"}
            if action == "CreateNetworkInterface":
                item = response["networkInterface"]
                yield (
                    item["networkInterfaceId"],
                    item["privateIpAddress"],
                    {"EC2 network interface"},
                )
            if action == "DeleteDBInstance" and request.get("skipFinalSnapshot") is False:
                yield request["finalDBSnapshotIdentifier"], None, {"Requested final RDS snapshot"}
            for operation, field, role in (
                ("CreateRole", "roleName", "IAM role"),
                ("CreateInstanceProfile", "instanceProfileName", "IAM instance profile"),
                ("CreatePolicy", "policyName", "IAM policy"),
                ("CreateBucket", "bucketName", "S3 bucket"),
                ("CreateDBInstance", "dBInstanceIdentifier", "RDS MySQL instance"),
                ("CreateDBSubnetGroup", "dBSubnetGroupName", "RDS subnet group"),
                ("CreateDBSnapshot", "dBSnapshotIdentifier", "RDS snapshot"),
                ("CreateFunction20150331", "functionName", "Lambda function"),
                ("CreateTrail", "name", "CloudTrail trail"),
                ("CreateLogGroup", "logGroupName", "CloudWatch log group"),
            ):
                if action == operation:
                    yield request[field], None, {role}
            for operation, field, role in (
                ("CreateVpc", "vpc.vpcId", "Virtual private cloud"),
                ("CreateSubnet", "subnet.subnetId", "VPC subnet"),
                ("CreateRouteTable", "routeTable.routeTableId", "VPC route table"),
                ("CreateInternetGateway", "internetGateway.internetGatewayId", "Internet gateway"),
                ("CreateSecurityGroup", "groupId", "EC2 security group"),
                (
                    "CreateNatGateway",
                    "CreateNatGatewayResponse.natGateway.natGatewayId",
                    "NAT gateway",
                ),
                ("CreateFlowLogs", "CreateFlowLogsResponse.flowLogIdSet.item", "VPC flow log"),
                ("CreateVolume", "volumeId", "EBS volume"),
                ("CreateSnapshot", "snapshotId", "EBS snapshot"),
            ):
                if action == operation:
                    value = response
                    for key in field.split("."):
                        value = value[key]
                    yield value, None, {role}


@pytest.mark.slow
@pytest.mark.parametrize(("dataset", "evidence"), [("botsv1", _bots), ("invictus-aws", _aws)])
def test_context_matches_logs(cache, dataset, evidence):
    observed = {host: (ip, roles) for host, ip, roles in evidence(cache)}
    rows = records(DATA / "context" / f"{dataset}.yaml")
    assets = {r.host: r for r in rows if r.kind == "asset"}
    assert assets.keys() <= observed.keys()
    for host, asset in assets.items():
        ip, roles = observed[host]
        assert asset.ip == ip, host
        assert asset.role in roles, host
    assert {host for row in rows for host in row.hosts or []} == assets.keys()

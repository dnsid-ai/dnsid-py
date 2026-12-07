"""Isolated registry processes with real evidence and substituted DNS/TLS transport."""

import copy
import datetime
import os
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import dns.zone
import httpx
import pytest

from dnsid import JWK, LogRegistry, TLSCertificate, TXTRecord
from dnsid.c2sp_tlog import C2spTlogReader, C2spTlogReaderOptions
from dnsid.c2sp_tlog.policy import parse_c2sp_policy_file
from dnsid.enums import DNSSECState


class IssuanceStore:
    def __init__(self):
        self.state = None

    def create_managed_issuance(self, state):
        if self.state is not None:
            return copy.deepcopy(self.state)
        self.persist_managed_issuance(state)

    def persist_managed_issuance(self, state):
        self.state = copy.deepcopy(state)

    def load_managed_issuance(self, domain):
        return copy.deepcopy(self.state)


class LocalEvidence:
    def __init__(self, url, zone_path, origin="test."):
        self.url, self.zone_path, self.origin = url, zone_path, origin
        self.http = httpx.Client(timeout=10, trust_env=False)

    def fetch_bounded(self, url, max_bytes):
        parsed = urlsplit(url)
        assert parsed.scheme == "https" and parsed.hostname.endswith(".test")
        with self.http.stream(
            "GET", self.url + parsed.path, headers={"Host": parsed.netloc}
        ) as resp:
            resp.raise_for_status()
            result = bytearray()
            for chunk in resp.iter_bytes():
                result.extend(chunk)
                assert len(result) <= max_bytes
            return bytes(result)

    def fetch_strict_json(self, url, allowed_host=None, domain_boundary=False, *, revalidate=False):
        import json

        return json.loads(self.fetch_bounded(url, 1024 * 1024)), TLSCertificate(
            not_after=datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1),
            san_dns_names=[urlsplit(url).hostname],
        )

    def fetch_txt(self, name):
        zone = dns.zone.from_file(self.zone_path, origin=self.origin)
        rdataset = zone.get_rdataset(name + ".", "TXT")
        records = [TXTRecord(list(record.strings), rdataset.ttl) for record in rdataset or []]
        return records, DNSSECState.UNKNOWN


def until(action, predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        result = action()
        if predicate(result):
            return result
        assert time.monotonic() < deadline, result
        time.sleep(0.1)


@contextmanager
def registry_server(directory, api):
    variable = "DNSID_SERVER_BIN" if api == "v2" else "DNSID_V1_SERVER_BIN"
    if not os.environ.get(variable):
        pytest.skip(f"set {variable} to run the isolated {api} server")
    binary = Path(os.environ[variable]).expanduser().resolve()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    config = directory / "server.yaml"
    if api == "v2":
        config.write_text(
            f"listen: 127.0.0.1:{port}\ndata: {directory}\nzone: test\nentity: registry.test\n"
            "external_url: https://registry.test\nauth:\n  name: anonymous\n"
            "dns:\n  name: zonefile\ntlog:\n  name: tessera\n  config:\n    scope: testnet\n"
            "resume_interval: 100ms\n"
        )
        command = [str(binary), "serve", "--config", str(config)]
        zone_path = directory / "zones/db.test"
        policy_url = "https://registry.test/tlog/dnsid-policy"
        entity_url = "https://registry.test/.well-known/dnsid/entity.jwks"
    else:
        config.write_text(
            "zone: dev.dnsid.test\ndefaults:\n  registryUrl: https://registry.test\n"
            "  jwksPath: /.well-known/jwks.json\n  statusPath: /.well-known/status.json\n"
            "agents: {}\n"
        )
        command = [
            str(binary), "serve", "--config", str(config), "--state", str(directory),
            "--listen", f"127.0.0.1:{port}",
        ]
        zone_path = directory / "coredns/host.db.dev.dnsid.test"
        policy_url = "https://registry.test/dnsid-policy"
        entity_url = "https://dnsid.dnsid.test/.well-known/dnsid-ek.json"
    with (directory / "server.log").open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=log)  # noqa: S603
        evidence = LocalEvidence(url, zone_path, "test." if api == "v2" else "dev.dnsid.test.")
        try:
            def healthy():
                assert process.poll() is None, (directory / "server.log").read_text()
                try:
                    return evidence.http.get(url + "/health").status_code == 200
                except httpx.ConnectError:
                    return False

            until(healthy, bool)
            if api == "v2":
                assert evidence.http.get(url + "/openapi.json").json()["info"]["version"] == "0.3.0"
            policy = parse_c2sp_policy_file(evidence.fetch_bounded(policy_url, 65536).decode())
            entity = JWK.from_dict(evidence.fetch_strict_json(entity_url)[0]["keys"][0])
            options = C2spTlogReaderOptions(
                policy=policy, transport=evidence, entity_key=entity,
                checkpoint_freshness_ms=300000,
            )
            logs = LogRegistry()
            logs.register("c2sp-tlog", lambda lr: C2spTlogReader(lr, options))
            yield SimpleNamespace(url=url, evidence=evidence, entity=entity, logs=logs)
        finally:
            evidence.http.close()
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            if process.returncode not in (0, -15):
                print((directory / "server.log").read_text())

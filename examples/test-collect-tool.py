#!/usr/bin/env python3
"""Local synthetic regression tests. No network, no actual attestations claimed."""
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("collector", pathlib.Path(__file__).with_name("collect-tool.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.bin = self.root / "test-binary"
        self.bin.write_bytes(b"trusted fixture")
        self.root.joinpath("Cargo.toml").write_text("[package]\n")
        self.root.joinpath("Cargo.lock").write_text("fixture")
        self.root.joinpath("deny.toml").write_text("[licenses]\n")
        self.store = self.root / "supply-chain"
        self.store.mkdir()
        for f in ("config.toml", "audits.toml", "imports.lock"):
            self.store.joinpath(f).write_text("# fixture\n")
        self.artifact = self.root / "artifact"
        self.artifact.write_bytes(b"fixture")

    def tearDown(self):
        self.temp.cleanup()

    def args(self, tool):
        return SimpleNamespace(tool=tool, binary=str(self.bin), version="version 1",
            cwd=str(self.root), deny_config=str(self.root / "deny.toml"),
            vet_store=str(self.store), artifact=str(self.artifact), repo="owner/repo",
            signer_workflow="owner/repo/.github/workflows/release.yml",
            signer_digest="1"*40, source_digest="2"*40)

    def mock_version_and(self, *results):
        return patch.object(c, "run", side_effect=[{"exit_code": 0, "output": "version 1"}, *results])

    def test_deny_locked_offline_and_digest(self):
        with self.mock_version_and({"exit_code": 0, "output": "ok"}) as run:
            report = c.collect(self.args("cargo-deny"))
        self.assertEqual(report["status"], "passed")
        self.assertIn("--frozen", run.call_args.args[1])
        self.assertEqual(report["input_sha256"]["lockfile"], c.sha256_file(self.root/"Cargo.lock"))

    def test_version_mismatch_never_runs(self):
        with patch.object(c, "run", return_value={"exit_code":0, "output":"version 2"}) as run:
            result = c.collect(self.args("cargo-deny"))
        self.assertEqual(result["status"], "not_run")
        self.assertEqual(run.call_count, 1)

    def test_missing_audit_store_never_runs(self):
        (self.store / "imports.lock").unlink()
        with self.mock_version_and() as run:
            result = c.collect(self.args("cargo-vet"))
        self.assertEqual(result["status"], "not_run")
        self.assertEqual(run.call_count, 1)

    def test_exemption_never_runs(self):
        (self.store / "config.toml").write_text('[[exemptions.sample]]\nversion="1.0.0"\ncriteria="safe-to-deploy"\n')
        with self.mock_version_and() as run:
            result = c.collect(self.args("cargo-vet"))
        self.assertEqual(result["status"], "not_run")
        self.assertEqual(run.call_count, 1)

    def test_vet_gap_is_failure(self):
        with self.mock_version_and({"exit_code":255,"output":'{"conclusion":"fail (vetting)"}'}) as run:
            result = c.collect(self.args("cargo-vet"))
        self.assertEqual(result["status"], "failed")
        command = run.call_args.args[1]
        for flag in ("--locked", "--frozen", "--no-minimize-exemptions", "--no-registry-suggestions"):
            self.assertIn(flag, command)

    def test_mutated_inputs_not_pass(self):
        def changed(binary, command, cwd, timeout):
            if "--version" in command:
                return {"exit_code":0,"output":"version 1"}
            (self.root/"Cargo.lock").write_text("altered")
            return {"exit_code":0,"output":"ok"}
        with patch.object(c,"run", side_effect=changed):
            result=c.collect(self.args("cargo-deny"))
        self.assertEqual(result["status"],"unknown")

    def test_gh_requires_full_sha(self):
        argument = self.args("gh-attestation")
        argument.signer_digest="main"
        with self.mock_version_and() as run:
            result=c.collect(argument)
        self.assertEqual(result["status"],"not_run")
        self.assertEqual(run.call_count,1)

    def test_gh_rejects_empty_or_unstructured_result(self):
        for value in ("[]","{}","[{}]","not-json"):
            with self.mock_version_and({"exit_code":0,"output":value}):
                result=c.collect(self.args("gh-attestation"))
            self.assertEqual(result["status"],"unknown")

    def test_gh_structured_success_uses_scope(self):
        value=json.dumps([{"attestation":{},"verificationResult":{}}])
        with self.mock_version_and({"exit_code":0,"output":value}) as run:
            result=c.collect(self.args("gh-attestation"))
        self.assertEqual(result["status"],"passed")
        self.assertIn("--deny-self-hosted-runners",run.call_args.args[1])
        self.assertEqual(result["provenance_scope"]["source_digest"],"2"*40)

    def test_output_limit(self):
        with patch.object(c,"MAX",1024):
            result=c.run(sys.executable,["-c","print('x'*20000)"],self.root,2)
        self.assertIsNone(result["exit_code"])
        self.assertTrue(result["truncated"])

    def test_timeout(self):
        result=c.run(sys.executable,["-c","import time; time.sleep(1)"],self.root,0.05)
        self.assertIsNone(result["exit_code"])
        self.assertEqual(result["output"],"TimeoutExpired")

if __name__=="__main__":
    unittest.main()

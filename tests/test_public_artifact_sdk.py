"""Synthetic, real Unix socket verification for the public cooperative SDK."""
from pathlib import Path
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent_pooper_scooper import jualm, provider_registry
from agent_pooper_scooper.artifact_sdk import ManagedTask
from tools import install_agent_hooks


class PublicArtifactSDKTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aps-sdk-", dir="/private/tmp" if sys.platform == "darwin" else None)
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.broker = jualm.JualmBroker.initialize(str(root / "state"))
        self.addCleanup(self.broker.close)
        scratch = root / "scratch"
        scratch.mkdir(mode=0o700)
        grant = self.broker.grant_root(str(scratch), label="synthetic")
        self.broker.run_root_canary(grant["root_id"])
        self.socket = str(root / "sdk.sock")
        self.server = jualm.JualmServer(self.broker, self.socket).start()
        self.addCleanup(self.server.close)
        self.task = ManagedTask(self.socket, task_id="task1", session_id="session1", producer_id="worker1")

    def test_real_socket_writer_reader_checkpoint_and_verified_unlink(self):
        with self.task.create("output.bin", role="scratch", register_event_id="reg1",
                              writer_event_id="writer1", regeneration_ref="fixture:generate") as writer:
            writer.stream.write(b"x" * 4096)
            artifact, path = writer.artifact_id, writer.path
            self.broker.sweep(session_id="session1")
            self.assertTrue(path.exists())
            writer.close_and_seal(release_event_id="release1", seal_event_id="seal1")
        self.task.session_end(event_id="end1")
        self.broker.sweep(session_id="session1")
        self.assertTrue(path.exists(), "terminal event cannot create proof")
        # Reopen session before checkpoint; a real producer explicitly verifies
        # its output and downstream dependencies. Native event delivery is separate.
        ref = self.task.future_reference(artifact, event_id="future1", stage="encode")
        reader = self.task.acquire_reader(artifact, event_id="read1")
        self.task.verified_checkpoint(artifact, event_id="cp1")
        self.broker.sweep(session_id="session1")
        self.assertTrue(path.exists())
        self.task.release(reader["lease_id"], event_id="read-release1")
        self.broker.sweep(session_id="session1")
        self.assertTrue(path.exists())
        self.task.release_future_reference(ref["ref_id"], event_id="future-release1")
        self.broker.sweep(session_id="session1")
        self.assertFalse(path.exists())
        self.assertEqual(self.broker.get_artifact(artifact)["state"], "VERIFIED_REMOVED")

    def test_abandonment_and_final_deliverable_are_preserved(self):
        with self.task.create("failed.tmp", role="scratch", register_event_id="reg2",
                              writer_event_id="writer2", regeneration_ref="fixture:retry") as writer:
            writer.stream.write(b"partial")
            partial, aid = writer.path, writer.artifact_id
        with self.task.create("final.txt", role="canonical", register_event_id="reg3",
                              writer_event_id="writer3") as writer:
            writer.stream.write(b"final deliverable")
            final = writer.path
            writer.close_and_seal(release_event_id="release3", seal_event_id="seal3")
        before = hashlib.sha256(final.read_bytes()).hexdigest()
        self.task.interrupt(event_id="interrupt1")
        self.task.session_end(event_id="end2")
        self.broker.sweep(session_id="session1")
        self.assertEqual(partial.read_bytes(), b"partial")
        self.assertEqual(hashlib.sha256(final.read_bytes()).hexdigest(), before)
        self.assertNotEqual(self.broker.get_artifact(aid)["state"], "VERIFIED_REMOVED")

    def test_no_adoption_truncation_or_symlink_traversal(self):
        path = self.task.scratch_dir / "existing.txt"
        path.write_bytes(b"protected")
        for leaf in ("existing.txt", "../escape", ".marker", "/absolute"):
            with self.assertRaises((jualm.JualmError, FileExistsError)):
                self.task.create(leaf, role="scratch", register_event_id="reg4",
                                 writer_event_id="writer4", regeneration_ref="fixture:retry")
        self.assertEqual(path.read_bytes(), b"protected")
        (self.task.scratch_dir / "symlink").symlink_to(path)
        with self.assertRaises(FileExistsError):
            self.task.create("symlink", role="scratch", register_event_id="reg5",
                             writer_event_id="writer5", regeneration_ref="fixture:retry")
        self.assertEqual(path.read_bytes(), b"protected")


class ProviderRegistryTests(unittest.TestCase):
    def test_discovery_is_read_only_and_exact_version_not_certification(self):
        with tempfile.TemporaryDirectory(prefix="aps-registry-") as directory:
            root = Path(directory).resolve()
            bin_path = root / "bin"
            bin_path.mkdir()
            for name in ("codex", "opencode"):
                p = bin_path / name
                p.write_text("#!/bin/sh\nexit 99\n")
                p.chmod(0o700)
            apps = root / "Applications"
            apps.mkdir()
            (apps / "Antigravity.app").mkdir()
            before = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
            with mock.patch("subprocess.Popen", side_effect=AssertionError("discovery executed a binary")):
                result = provider_registry.discover_providers(home=root, search_path=str(bin_path),
                    application_dirs=[apps], observed_versions={"codex": "0.172.0"})
            after = sorted(str(p.relative_to(root)) for p in root.rglob("*"))
            self.assertEqual(before, after)
            entries = {x["provider"]: x for x in result["providers"]}
            self.assertEqual(entries["codex"]["profile"]["profile"], "documented_candidate")
            self.assertEqual(entries["opencode"]["status"], "observation_only")
            self.assertTrue(entries["antigravity"]["detected_application"])
            self.assertFalse(entries["gemini"]["detected"])
            for entry in entries.values():
                self.assertFalse(entry["auto_cleanup_ready"])
                self.assertFalse(entry["lifecycle_verified"])
                self.assertIsNone(entry["runtime_connected"])
                self.assertEqual(entry["cleanup_authority"], "none")
            self.assertIs(install_agent_hooks.VERSIONED_EVENT_PROFILES, provider_registry.VERSIONED_EVENT_PROFILES)

if __name__ == "__main__":
    unittest.main()

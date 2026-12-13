import contextlib
import io
import json
import os
import unittest
from unittest import mock

import release

OLD = "sha256:" + "0" * 64
NEW = "sha256:" + "1" * 64
OTHER = "sha256:" + "2" * 64
ROOTS = ("g.example/test", "d.example/test")
VERSION = "v1.0.0"
COMMIT = "a" * 40


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tags = {}
        self.indices = dict.fromkeys(release.IMAGES, NEW)
        self.fail_after_push = None
        self.pushed = []
        self.arches = list(release.ARCHES)
        self.commit = COMMIT
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.dict(os.environ, CANDIDATE="candidate"))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.stack.enter_context(mock.patch.object(release, "crane", side_effect=self.crane))
        for root in ROOTS:
            for name in release.IMAGES:
                self.tags[f"{root}/{name}:latest"] = OLD
                self.tags[f"{root}/{name}:candidate"] = NEW

    def crane(self, action, ref, *args, optional=False):
        if action == "digest":
            if ref not in self.tags and not optional:
                raise RuntimeError("missing tag")
            return self.tags.get(ref)
        if action == "manifest":
            return json.dumps({"manifests": [
                {"platform": {"os": "linux", "architecture": arch}, "digest": arch}
                for arch in self.arches
            ]})
        if action == "config":
            labels = {"org.opencontainers.image.revision": self.commit,
                      "org.opencontainers.image.version": VERSION}
            return json.dumps({"os": "linux", "architecture": ref.split("@")[1],
                               "config": {"Labels": labels}})
        self.assertIn(action, ("tag", "copy"))
        repo, digest = ref.split("@")
        tag = args[0] if action == "copy" else repo + ":" + args[0]
        self.pushed.append(tag)
        self.tags[tag] = digest
        if tag == self.fail_after_push:
            self.fail_after_push = None
            raise RuntimeError("lost confirmation")

    def test_stage_is_idempotent_and_recovers_to_new_registry(self):
        first = release.stage(ROOTS[:1], VERSION, COMMIT)
        self.assertEqual(first, self.indices)
        for name in release.IMAGES:
            self.tags[f"{ROOTS[0]}/{name}:candidate"] = OTHER
        result = release.stage(ROOTS, VERSION, COMMIT)
        self.assertEqual(result, first)
        release.verify(ROOTS, VERSION, COMMIT, result)
        count = len(self.pushed)
        release.stage(ROOTS, VERSION, COMMIT)
        self.assertEqual(count, len(self.pushed))
        self.assertFalse(any(ref.endswith(":latest") for ref in self.pushed))
        release.promote(ROOTS, VERSION, result)
        self.assertEqual(4, sum(ref.endswith(":latest") and value == NEW for ref, value in self.tags.items()))

    def test_partial_failure_restores_both_registries(self):
        for root in ROOTS:
            for name in release.IMAGES:
                self.fail_after_push = f"{root}/{name}:latest"
                before = self.tags.copy()
                with self.assertRaisesRegex(RuntimeError, "lost confirmation"):
                    release.promote(ROOTS, VERSION, self.indices)
                self.assertEqual(self.tags, before)

    def test_missing_architecture_blocks_staging(self):
        self.arches = ["amd64"]
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            release.stage(ROOTS, VERSION, COMMIT)
        self.assertFalse(self.pushed)

    def test_fixed_version_cannot_change_commit(self):
        self.commit = "b" * 40
        with self.assertRaisesRegex(RuntimeError, "mismatched"):
            release.stage(ROOTS, VERSION, COMMIT)
        self.assertFalse(self.pushed)

    def test_changed_fixed_version_blocks_promotion(self):
        release.stage(ROOTS, VERSION, COMMIT)
        self.tags[f"{ROOTS[1]}/shadoworbit-agent:{VERSION}"] = OTHER
        with self.assertRaisesRegex(RuntimeError, "unexpected digest"):
            release.verify(ROOTS, VERSION, COMMIT, self.indices)
        self.assertFalse(any(ref.endswith(":latest") for ref in self.pushed))

    def test_main_does_not_move_latest(self):
        release.promote(ROOTS[:1], "main", self.indices)
        self.assertEqual(self.pushed, [f"{ROOTS[0]}/{name}:main" for name in release.IMAGES])

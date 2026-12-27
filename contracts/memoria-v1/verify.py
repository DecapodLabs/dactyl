"""Independently verify the public v1 examples using Draft 2020-12 and native Git."""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import unittest

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parent


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def validator(name):
    schema = load(name)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class WireExamples(unittest.TestCase):
    def setUp(self):
        self.rpc = validator("memoria.object-store.v1.schema.json")
        self.git = validator("memoria.git-object-store.v1.schema.json")
        self.messages = load("examples.json")

    def test_canonical_exchange(self):
        for message in self.messages.values():
            self.rpc.validate(message)
        commit = self.messages["commit"]
        self.assertEqual(commit["repository_scope"], commit["project_id"])
        self.assertEqual(self.messages["receipt"]["refs"], self.messages["readback"]["refs"])
        objects = {}
        for item in commit["objects"]:
            body = base64.b64decode(item["data_b64"], validate=True)
            self.assertEqual(len(body), item["byte_len"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), item["content_sha256"])
            objects[item["object_key"]] = body
            if item.get("content_type") != "application/x-git-object":
                continue
            meta = item["metadata"]
            self.git.validate(meta)
            header, data = body.split(b"\0", 1)
            self.assertEqual(header, f"{meta['git_type']} {len(data)}".encode())
            self.assertEqual(meta["git_size"], len(data))
            oid = subprocess.check_output(
                ["git", "hash-object", "-t", meta["git_type"], "--stdin"], input=data
            ).decode().strip()
            self.assertEqual(meta["git_oid"], oid)
            self.assertEqual(item["object_key"], f"git/objects/{oid[:2]}/{oid[2:]}")
        tip = commit["ref_ops"][0]["new_target_oid"]
        self.assertEqual(tip, self.messages["receipt"]["refs"][0]["target_oid"])
        tip_body = objects[f"git/objects/{tip[:2]}/{tip[2:]}"]
        tree = tip_body.split(b"\0", 1)[1].splitlines()[0].decode().removeprefix("tree ")
        self.assertEqual(objects[f"git/objects/{tree[:2]}/{tree[2:]}"], b"tree 0\0")
        seal = commit["archive_seals"][0]
        chunks = b"".join(objects[key] for key in seal["chunk_keys"])
        self.assertEqual(hashlib.sha256(chunks).hexdigest(), seal["archive_sha256"])
        self.assertEqual(len(chunks), seal["total_bytes"])

    def test_malformed_messages(self):
        req = self.messages["commit"]
        first = req["objects"][0]
        meta = first["metadata"]
        self.assertFalse(self.git.is_valid(dict(meta, git_hash="sha256")))
        self.assertFalse(self.git.is_valid(dict(meta, chunked=True)))
        self.assertFalse(self.rpc.is_valid(dict(req, schema_version=meta["schema_version"])))
        self.assertFalse(self.rpc.is_valid(dict(req, objects=[dict(first, if_none_match=True)])))
        op = req["ref_ops"][0].copy()
        op["new_oid"] = op.pop("new_target_oid")
        self.assertFalse(self.rpc.is_valid(dict(req, ref_ops=[op])))
        seal = req["archive_seals"][0]
        for change in (dict(chunk_keys=[]), dict(max_record_id="F" * 32)):
            self.assertFalse(self.rpc.is_valid(dict(req, archive_seals=[dict(seal, **change)])))
        receipt = self.messages["receipt"]
        self.assertFalse(self.rpc.is_valid(dict(receipt, archives_sealed=1)))
        self.assertFalse(self.rpc.is_valid(dict(receipt, refs=receipt["refs"] * 2)))
        readback = self.messages["readback"].copy()
        readback["object_heads"] = readback.pop("heads")
        self.assertFalse(self.rpc.is_valid(readback))


if __name__ == "__main__":
    unittest.main()

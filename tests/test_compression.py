import ctypes
import errno
import json
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recovery import compression as c
from recovery.backup_tree import differences, scan_tree


def header(size, kind=8):
    return b"fpmc" + kind.to_bytes(4, "little") + size.to_bytes(8, "little")


class CompressionEvidenceTests(unittest.TestCase):
    def test_fork_is_streamed_and_last_byte_is_checked(self):
        data = bytearray(b"a" * (c.CHUNK + 7))
        calls = []

        def read(fd, name, buf, size, offset=0):
            self.assertEqual(name, c.FORK)
            if buf is None:
                return len(data)
            calls.append((offset, size))
            ctypes.memmove(buf, bytes(data[offset:offset + size]), size)
            return size

        with patch.object(c, "read_buffer", return_value=header(len(data))), \
                patch.object(c, "_read", side_effect=read):
            first = c.compression_digest(1, len(data))
            self.assertEqual(calls, [(0, c.CHUNK), (c.CHUNK, 7)])
            data[-1] = 98
            self.assertNotEqual(first, c.compression_digest(1, len(data)))

    def test_short_missing_or_changed_fork_fails_closed(self):
        with patch.object(c, "read_buffer", return_value=header(100)):
            for sizes, count in (([None], 0), ([0], 0), ([20], 19), ([20], -1),
                                 ([20, 21], 20), ([20, None], 20)):
                with self.subTest(sizes=sizes, count=count), \
                        patch.object(c, "_fork_size", side_effect=sizes), \
                        patch.object(c, "_read", return_value=count), self.assertRaises(ValueError):
                    c.compression_digest(1, 100)
            with patch.object(c, "_read", return_value=2**32), self.assertRaises(ValueError):
                c.compression_digest(1, 100)

    def test_inline_header_and_unreadable_fork(self):
        for value in (b"", b"wrong" * 4, header(101)):
            with patch.object(c, "read_buffer", return_value=value), self.assertRaises(ValueError):
                c.compression_digest(1, 100)

        def missing(*args):
            ctypes.set_errno(errno.ENOATTR)
            return -1

        def denied(*args):
            ctypes.set_errno(errno.EACCES)
            return -1

        for value in (header(100, 9), header(100, 99) + b"unknown", header(100) + b"ambiguous"):
            with patch.object(c, "read_buffer", return_value=value), \
                    patch.object(c, "_read", side_effect=missing), self.assertRaises(ValueError):
                c.compression_digest(1, 100)
        with patch.object(c, "read_buffer", return_value=header(100, 9) + b"inline"):
            with patch.object(c, "_read", side_effect=missing):
                self.assertEqual(len(c.compression_digest(1, 100)), 32)
            with patch.object(c, "_read", side_effect=denied), self.assertRaises(PermissionError):
                c.compression_digest(1, 100)


class PhysicalCompressionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        source = self.root / "source"
        source.mkdir()
        self.key = Path("private-fixture")
        (source / self.key).write_bytes(bytes(range(224)) * 2048)
        self.raw = subprocess.check_output(
            ["/usr/bin/aa", "archive", "-d", source, "-a", "raw"], timeout=30)

    def compressed(self, algorithm):
        path = self.root / algorithm
        path.mkdir()
        subprocess.run(["/usr/bin/aa", "extract", "-d", path, "-afsc", algorithm,
                        "-afsc-all", "-no-ignore-eperm"], input=self.raw, check=True, timeout=30)
        self.assertTrue((path / self.key).stat().st_flags & stat.UF_COMPRESSED)
        return path

    def test_recompression_does_not_pass_on_logical_bytes_and_flags_alone(self):
        first = scan_tree(self.compressed("zlib"), deep=True)
        second = scan_tree(self.compressed("lzvn"), deep=True)
        self.assertFalse(first["errors"] or second["errors"])
        result = differences(first, second)
        self.assertEqual(result["matchedFileContents"], 1)
        self.assertEqual(result["compressionFlagsLost"], 0)
        self.assertEqual(result["matchedCompressionRecords"], 0)
        self.assertEqual(result["differences"]["compression"], 1)
        self.assertFalse(result["match"])
        self.assertNotIn(self.key.name, json.dumps(result))
        self.assertNotIn(first["entries"][self.key]["compression"].hex(), json.dumps(result))

    def test_compare_preserved_lost_and_unreadable_metadata(self):
        path = self.compressed("lzvn")
        shallow = scan_tree(path, deep=False)
        self.assertEqual(shallow["summary"]["compressedFiles"], 1)
        self.assertEqual(shallow["summary"]["hashedCompressionRecords"], 0)
        before = scan_tree(path, deep=True)
        self.assertEqual(before["summary"]["hashedCompressionRecords"], 1)
        same = differences(before, scan_tree(path, deep=True))
        self.assertTrue(same["match"])
        self.assertEqual(same["matchedCompressionRecords"], 1)
        lost = differences(before, scan_tree(self.root / "source", deep=True))
        self.assertEqual(lost["compressionFlagsLost"], 1)
        self.assertFalse(lost["match"])
        with patch("recovery.backup_tree.compression_digest", side_effect=OSError):
            partial = scan_tree(path, deep=True)
        self.assertEqual(partial["summary"]["hashedCompressionRecords"], 0)
        self.assertFalse(differences(partial, partial)["match"])
        del before["entries"][self.key]["compression"]
        with self.assertRaises(ValueError):
            differences(before, before)

    def test_resource_fork_stream_identity_is_separate_from_content(self):
        def fixture(name):
            path = self.root / name
            path.mkdir()
            file = path / "payload"
            file.write_bytes(b"data")
            (file / "..namedfork/rsrc").write_bytes(b"a" * 32768)
            return path

        def manifest(path):
            return subprocess.check_output(
                ["/usr/sbin/mtree", "-c", "-n", "-P", "-x", "-k", "type,xattrsdigest", "-p", path],
                timeout=30)

        first, second = fixture("first"), fixture("second")
        source, copy = manifest(first), manifest(second)
        pattern = rb"xattrsdigest=([a-f0-9]{64})\.([0-9]+)"
        (digest, stream), = re.findall(pattern, source)
        (other_digest, other_stream), = re.findall(pattern, copy)
        self.assertEqual(digest, other_digest)
        self.assertNotEqual(stream, other_stream)
        command = ["/usr/sbin/mtree", "-P", "-x", "-p", second]
        subprocess.run(command, input=source, capture_output=True, check=True, timeout=30)
        (second / "payload/..namedfork/rsrc").write_bytes(b"b" * 32768)
        changed = subprocess.run(command, input=source, capture_output=True, timeout=30)
        self.assertEqual(changed.returncode, 2)
        self.assertIn(b"xattrsdigest", changed.stdout)

"""Unit tests for Secure File Shredder."""

import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from shredder import build_pass_plan, shred_directory, shred_file


class TestSecureFileShredder(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        # Ensure any read-only test files can be cleaned up on Windows
        for item in self.tmp.rglob("*"):
            try:
                item.chmod(item.stat().st_mode | stat.S_IWRITE)
            except OSError:
                pass
        self._tmpdir.cleanup()

    def test_pass_plans(self) -> None:
        self.assertEqual(len(build_pass_plan("fast")), 1)
        self.assertEqual(len(build_pass_plan("dod")), 3)
        self.assertEqual(len(build_pass_plan("dod7")), 7)
        self.assertEqual(len(build_pass_plan(passes=5, final_zero=True)), 6)
        with self.assertRaises(ValueError):
            build_pass_plan("unknown-profile")
        with self.assertRaises(ValueError):
            build_pass_plan(passes=0)

    def test_overwrite_no_delete_changes_bytes_and_zeros(self) -> None:
        target = self.tmp / "sensitive.txt"
        original = b"Super secret credentials: admin / P@ssw0rd2026!\n" * 50
        target.write_bytes(original)

        # Random overwrite without delete must change file contents while keeping length
        res_rand = shred_file(target, profile="dod", verify=True, delete=False)
        self.assertTrue(res_rand.verified)
        self.assertFalse(res_rand.deleted)
        self.assertEqual(res_rand.passes_completed, 3)
        self.assertTrue(target.exists())
        self.assertEqual(target.stat().st_size, len(original))
        self.assertNotEqual(target.read_bytes(), original)

        # Final zero pass must leave all bytes equal to 0x00
        res_zero = shred_file(target, profile="fast", final_zero=True, verify=True, delete=False)
        self.assertTrue(res_zero.verified)
        self.assertEqual(target.read_bytes(), b"\x00" * len(original))

    def test_shred_and_delete_file(self) -> None:
        target = self.tmp / "delete_me.bin"
        target.write_bytes(bytes(range(256)) * 400)  # ~100 KiB binary file

        res = shred_file(target, profile="dod7", verify=True, delete=True, chunk_size=16384)
        self.assertTrue(res.deleted)
        self.assertTrue(res.verified)
        self.assertEqual(res.passes_completed, 7)
        self.assertFalse(target.exists())
        # Ensure no obfuscated temporary name remained in the directory
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_dry_run_does_not_modify_or_delete(self) -> None:
        target = self.tmp / "keep.txt"
        content = b"Do not touch this file during dry-run!"
        target.write_bytes(content)

        res = shred_file(target, profile="dod", dry_run=True)
        self.assertTrue(res.dry_run)
        self.assertFalse(res.deleted)
        self.assertEqual(res.passes_completed, 0)
        self.assertTrue(target.exists())
        self.assertEqual(target.read_bytes(), content)

    def test_readonly_file_requires_force(self) -> None:
        target = self.tmp / "readonly.txt"
        target.write_bytes(b"locked data")
        target.chmod(stat.S_IREAD)

        with self.assertRaises(PermissionError):
            shred_file(target, profile="fast", force=False)
        self.assertTrue(target.exists())

        res = shred_file(target, profile="fast", force=True)
        self.assertTrue(res.deleted)
        self.assertFalse(target.exists())

    def test_recursive_directory_shred(self) -> None:
        folder = self.tmp / "secret_dir"
        sub = folder / "nested"
        sub.mkdir(parents=True)
        (folder / "a.txt").write_text("file a", encoding="utf-8")
        (sub / "b.bin").write_bytes(b"\xAA\xBB\xCC" * 100)

        results = shred_directory(folder, profile="fast", verify=True, delete=True)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.deleted and r.verified for r in results))
        self.assertFalse(folder.exists())

    def test_empty_file_shred(self) -> None:
        target = self.tmp / "empty.txt"
        target.write_bytes(b"")
        res = shred_file(target, profile="dod", verify=True, delete=True)
        self.assertTrue(res.deleted)
        self.assertTrue(res.verified)
        self.assertFalse(target.exists())

    def test_cli_end_to_end(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        main_py = repo_root / "main.py"
        target = self.tmp / "cli_secret.txt"
        target.write_text("Sensitive CLI payload 2026!", encoding="utf-8")

        # Dry-run first
        r_dry = subprocess.run(
            [sys.executable, str(main_py), str(target), "--profile", "dod", "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("[DRY-RUN]", r_dry.stdout)
        self.assertTrue(target.exists())

        # Actual shred with -y and --verify
        r_shred = subprocess.run(
            [sys.executable, str(main_py), str(target), "--passes", "3", "--zero", "--verify", "-y"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("[OK]", r_shred.stdout)
        self.assertIn("verified", r_shred.stdout)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()

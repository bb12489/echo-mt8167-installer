from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class NativeRollbackChecks(unittest.TestCase):
    def test_actual_bcb_restore_preserves_counters_success_and_other_record_data(self):
        harness = Path(__file__).with_name("rollback_mtd_harness.c")
        source = harness.parent.parent / "recovery/nand/crumpet-mtd.c"
        compiler = shutil.which("cc")
        if compiler is None or not source.exists():
            self.skipTest("native NAND harness runs in the Linux source/build environment")
        with tempfile.TemporaryDirectory() as folder:
            executable = Path(folder) / "rollback-test"
            subprocess.run([compiler, "-Wall", "-Wextra", "-Werror", "-O2", str(harness),
                            "-o", str(executable)], check=True, capture_output=True)
            result = subprocess.run([str(executable), str(Path(folder) / "nand.bin")],
                                    check=True, capture_output=True)
            self.assertIn(b"both counters/success flags", result.stdout)

    def test_device_node_creation_race_revalidates_the_result(self):
        harness = Path(__file__).with_name("ubi_node_harness.c")
        source = harness.parent.parent / "recovery/nand/crumpet-ubi.c"
        compiler = shutil.which("cc")
        if compiler is None or not source.exists():
            self.skipTest("native UBI harness runs in the Linux source/build environment")
        with tempfile.TemporaryDirectory() as folder:
            executable = Path(folder) / "node-test"
            subprocess.run([compiler, "-Wall", "-Wextra", "-Werror", "-O2", str(harness),
                            "-o", str(executable)], check=True, capture_output=True)
            (Path(folder) / "dev").write_text("250:1\n")
            for mode, expected in (("race", 0), ("mismatch", 1)):
                result = subprocess.run([str(executable), folder, mode], capture_output=True)
                self.assertEqual(result.returncode, expected, result.stderr)

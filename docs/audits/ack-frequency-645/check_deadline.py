"""Offline checks: the only real child in these tests is a local sleeper."""
import contextlib
import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SOURCE=pathlib.Path(__file__).resolve().parent


class TestDeadline(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name).resolve()
        for name in ("campaign.py","analyze.py"):
            shutil.copy(SOURCE/name,self.root/name)
        for name in ("transfer","cert.pem","key.pem","payload.bin"):
            (self.root/name).write_bytes(b"offline")
        (self.root/"transfer").chmod(0o700)
        spec=importlib.util.spec_from_file_location("check_staged_campaign",self.root/"campaign.py")
        self.c=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.c)
        self.args=[self.root,"a"*40,*[self.c.sha(self.root/n) for n in ("transfer","campaign.py","analyze.py","payload.bin")]]

    def test_executing_driver_and_analyzer(self):
        other=self.root/"other"
        other.mkdir()
        for p in self.root.iterdir():
            if p.is_file():shutil.copy(p,other/p.name)
        self.args[0]=other
        with self.assertRaisesRegex(ValueError,"executing campaign driver"):
            self.c.dispatch(*self.args)
        self.assertFalse((other/"campaign.json").exists())
        self.args[0]=self.root
        with (self.root/"analyze.py").open("a") as f:f.write("\n# stale\n")
        with self.assertRaisesRegex(ValueError,"analyzer"):
            self.c.dispatch(*self.args)
        self.assertFalse((self.root/"campaign.json").exists())

    def simulate(self, stall):
        real_run=subprocess.run
        def command(argv,**options):
            if argv[0] in ("/usr/bin/uname","/usr/sbin/tc"):
                return subprocess.CompletedProcess(argv,0,stdout="fixture\n")
            self.assertEqual(argv[:3],["sudo","-n","/usr/sbin/ip"])
            setup=argv[3:6]==["-n",f"a645s-{self.c.os.getpid()}","link"]
            cleanup=argv[3:5]==["netns","pids"]
            if stall=="setup" and setup or stall=="cleanup" and cleanup:
                # Exercise real subprocess timeout while entirely offline.
                return real_run([sys.executable,"-c","import time; time.sleep(5)"],**options)
            return subprocess.CompletedProcess(argv,0,stdout="")
        def calibrate(*args):
            if stall=="ready":
                self.c.wait_ready(self.root/"no-worker-ready",mock.Mock(poll=lambda:None),12)
            raise RuntimeError("stub calibration complete")
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(self.c,"TIME_LIMIT",.5))
            stack.enter_context(mock.patch.object(self.c,"CLEANUP_RESERVE",.2))
            stack.enter_context(mock.patch.object(self.c,"configure",return_value=None))
            stack.enter_context(mock.patch.object(self.c,"calibration",side_effect=calibrate))
            stack.enter_context(mock.patch.object(subprocess,"run",side_effect=command))
            start=time.monotonic()
            with self.assertRaises((TimeoutError,self.c.CleanupError,subprocess.TimeoutExpired)):
                self.c.dispatch(*self.args)
            elapsed=time.monotonic()-start
        self.assertLess(elapsed,1.5)
        rec=self.c.json.loads((self.root/"campaign.json").read_text())
        self.assertEqual(rec["attempts"],[])
        self.assertIn("error",rec)
        return rec

    def test_stalled_setup(self):
        rec=self.simulate("setup")
        self.assertEqual(set(rec["calibration_custody"]["namespace_cleanup"].values()),{"released"})

    def test_stalled_ready(self):
        rec=self.simulate("ready")
        self.assertIn("readiness timed out",rec["error"])
        self.assertEqual(set(rec["calibration_custody"]["namespace_cleanup"].values()),{"released"})

    def test_stalled_cleanup(self):
        rec=self.simulate("cleanup")
        self.assertIn("release unconfirmed",rec["error"])
        self.assertTrue(all(s.startswith("release unconfirmed") for s in rec["calibration_custody"]["namespace_cleanup"].values()))


if __name__=="__main__":
    unittest.main()

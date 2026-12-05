"""Offline checks: the only real child in these tests is a local sleeper."""
import contextlib
import importlib.util
import pathlib
import shutil
import os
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
            self.assertEqual(argv[:7],["/usr/bin/sudo","-n","/usr/bin/python3","-I","-S","-B","-c"])
            self.assertEqual(argv[7],self.c.PRIVILEGED_TIMEOUT)
            self.assertGreater(int(argv[8]),0)
            setup=argv[9:12]==["-n",f"a645s-{self.c.os.getpid()}","link"]
            cleanup=argv[9:11]==["netns","pids"]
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
            with self.assertRaises((RuntimeError,TimeoutError,self.c.CleanupError,subprocess.TimeoutExpired)):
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
        self.assertIn("stub calibration complete",rec["error"])
        self.assertIn("release unconfirmed",rec["calibration_custody"]["cleanup_error"])
        self.assertTrue(all(s.startswith("release unconfirmed") for s in rec["calibration_custody"]["namespace_cleanup"].values()))


    def test_expired_after_privilege_admission(self):
        # An artificially delayed admission cannot start the network command.
        argv=self.c.supervised(("/usr/sbin/ip","netns","pids","a645s-4242"),time.monotonic()+.02)
        self.assertEqual(argv[7],self.c.PRIVILEGED_TIMEOUT)
        time.sleep(.04)
        done=subprocess.run([sys.executable,*argv[3:]],timeout=2)
        self.assertEqual(done.returncode,124)

    @unittest.skipUnless(sys.platform=="linux" and hasattr(os,"pidfd_open"),
                         "exercise the Linux venue's process-group supervisor")
    def test_inner_supervisor_outlives_coordinator(self):
        self.assertNotEqual(os.geteuid(),0,"all offline process tests must be unprivileged")
        heartbeat=self.root/"heartbeat"
        # A live descendant writes periodically, ignores TERM, and self-exits
        # within three seconds even if this regression fails.
        writer = """import os, sys, time, signal
signal.signal(signal.SIGTERM, signal.SIG_IGN)
direct = os.fork() != 0
stop=time.monotonic()+3
with open(sys.argv[1] + (".direct" if direct else ""),"w") as f:
    while time.monotonic()<stop:
        print(time.monotonic_ns(),file=f,flush=True)
        time.sleep(.01)
"""
        deadline=time.monotonic()+.7
        inner=self.c.supervised(("/usr/sbin/ip","netns","pids","a645s-4242"),deadline)
        # Substitute only the fixed ip operand in the unprivileged test
        # interpreter. The actual supervisor creates the child group, polls
        # its pidfd and applies the absolute cutoff.
        stub = """import os, sys
actual = os.posix_spawn
def substitute(path, args, env, **options):
    assert path == args[0] == "/usr/sbin/ip" and args[1:] == ["netns","pids","a645s-4242"]
    return actual(sys.executable,[sys.executable,"-I","-S","-c",%r,%r],env,**options)
os.posix_spawn = substitute
""" % (writer,str(heartbeat))
        worker=[sys.executable,"-I","-S","-c",stub+inner[7],*inner[8:]]
        # This launcher is the unprivileged stand-in for the outer sudo
        # coordinator. Kill it, leaving the nested supervisor responsible.
        launcher=subprocess.Popen([sys.executable,"-c",
            "import subprocess,sys,time; subprocess.Popen(sys.argv[1:]); time.sleep(4)",*worker],
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            paths=[heartbeat,heartbeat.with_suffix(".direct")]
            while time.monotonic()<deadline and not all(p.exists() and p.stat().st_size for p in paths):
                time.sleep(.005)
            self.assertTrue(all(p.exists() for p in paths))
            launcher.kill()
            launcher.wait(timeout=2)
            time.sleep(max(0,deadline-time.monotonic())+.05)
            before=[p.read_bytes() for p in paths]
            self.assertTrue(all(len(b.splitlines())>1 for b in before))
            time.sleep(.12)
            self.assertEqual([p.read_bytes() for p in paths],before,
                             "direct target or descendant survived the absolute deadline")
        finally:
            if launcher.poll() is None:
                launcher.kill()
                launcher.wait(timeout=2)


if __name__=="__main__":
    unittest.main()

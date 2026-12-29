"""Self test for the build status handling in make.py (LZT-3043).

Pure python: HTTP and subprocess are mocked, nothing is built and no server is called.
make.py is a script, so only its definitions (everything before it reads the command line)
are loaded here.

Run: python3 scripts/test_make_status.py
"""
import ast
import hashlib
import json
import os
import plistlib
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

try:
    import requests  # noqa: F401
except ImportError:  # the builder venv has requests; a bare python3 may not
    stub = types.ModuleType("requests")

    class RequestException(Exception):
        pass

    stub.RequestException = RequestException
    stub.ConnectionError = type("ConnectionError", (RequestException,), {})
    stub.get = stub.post = lambda *a, **k: (_ for _ in ()).throw(AssertionError("no real HTTP in tests"))
    sys.modules["requests"] = stub
import requests  # noqa: E402


def load_make_definitions():
    path = os.path.join(HERE, "make.py")
    with open(path) as f:
        tree = ast.parse(f.read(), path)
    body = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "args" for t in node.targets):
            break
        body.append(node)
    ns = {"__name__": "make_defs", "__file__": path}
    exec(compile(ast.Module(body=body, type_ignores=[]), path, "exec"), ns)
    return ns


M = load_make_definitions()


class FakeResponse:
    def __init__(self, status_code=200, body=None, text=None):
        self.status_code = status_code
        self.text = text if text is not None else ("" if body is None else json.dumps(body))

    def json(self):
        return json.loads(self.text)


class FakeServer:
    """Records every status POST and answers from a script of replies (the last one repeats)."""

    def __init__(self, *replies):
        self.replies = list(replies) or [FakeResponse(200, {})]
        self.posts = []
        self.lock = threading.Lock()

    def post(self, url, headers=None, json=None, timeout=None, **kwargs):
        with self.lock:
            self.posts.append(json)
            reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def statuses(self):
        return [p.get("status") for p in self.posts if "status" in p]

    def heartbeats(self):
        return [p for p in self.posts if p.get("heartbeat")]


class FakeProc:
    """A command that runs until it is killed (or finishes when finish_after is given)."""

    def __init__(self, pid, lines=None):
        self.pid = pid
        self.returncode = None
        self._done = threading.Event()
        self.stdout = iter(lines) if lines is not None else None

    def wait(self, timeout=None):
        if not self._done.wait(timeout):
            raise subprocess.TimeoutExpired("fake", timeout)
        return self.returncode

    def poll(self):
        return self.returncode if self._done.is_set() else None

    def finish(self, code):
        self.returncode = code
        self._done.set()


class FakeOS:
    """Popen and killpg stand-ins: killpg ends the fake command of that process group."""

    def __init__(self, finish_code=None):
        self.procs = {}
        self.kills = []
        self.popen_kwargs = []
        self.finish_code = finish_code

    def popen(self, cmd, **kwargs):
        self.popen_kwargs.append(kwargs)
        proc = FakeProc(5000 + len(self.procs), lines=[] if kwargs.get("stdout") else None)
        self.procs[proc.pid] = proc
        if self.finish_code is not None:
            proc.finish(self.finish_code)
        return proc

    def killpg(self, pid, sig):
        self.kills.append((pid, sig))
        proc = self.procs.get(pid)
        if proc is None or proc.poll() is not None:
            raise ProcessLookupError(pid)
        proc.finish(-sig)


class StatusTest(unittest.TestCase):

    def setUp(self):
        self.saved = {k: M[k] for k in ("STATUS_BACKOFF_SECONDS", "HEARTBEAT_SECONDS", "COMMAND_TIMEOUT_SECONDS")}
        M["STATUS_BACKOFF_SECONDS"] = 0
        M["HEARTBEAT_SECONDS"] = 0.05

    def tearDown(self):
        M.update(self.saved)

    def reporter(self, build_id="b-123"):
        return M["BuildReporter"]("https://example.invalid", {"Authorization": "x"}, "app1", build_id)

    def patched(self, server, fake_os=None):
        fake_os = fake_os or FakeOS()
        return (mock.patch.object(requests, "post", server.post),
                mock.patch.object(subprocess, "Popen", fake_os.popen),
                mock.patch.object(os, "killpg", fake_os.killpg))

    def run_with(self, server, build, fake_os=None):
        fake_os = fake_os or FakeOS()
        p1, p2, p3 = self.patched(server, fake_os)
        reporter = self.reporter()
        with p1, p2, p3:
            code = M["run_guarded"](reporter, build)
        return code, reporter, fake_os

    def test_build_id_sent_with_every_report(self):
        server = FakeServer()
        fake_os = FakeOS(finish_code=0)

        def build(reporter):
            reporter.report({"status": "IN_PROGRESS"})
            self.assertEqual(M["run_command"](reporter, "flutter pub get", "flutter pub get", cwd="x", shell=True), 0)
            reporter.heartbeat()
            reporter.report({"status": "SUCCESS", "androidAppURL": "u"}, final=True)

        code, reporter, _ = self.run_with(server, build, fake_os)
        self.assertEqual(code, 0)
        self.assertTrue(server.posts)
        for body in server.posts:
            self.assertEqual(body.get("buildId"), "b-123")
        self.assertEqual(server.statuses(), ["IN_PROGRESS", "SUCCESS"])
        self.assertEqual(server.heartbeats()[0], {"buildId": "b-123", "heartbeat": True})
        self.assertTrue(fake_os.popen_kwargs[0]["start_new_session"])

    def test_cancelled_reply_stops_the_build_and_kills_the_command(self):
        # IN_PROGRESS ok, the heartbeat before the command ok, the next (background) one says cancelled
        server = FakeServer(FakeResponse(200, {}), FakeResponse(200, {}), FakeResponse(200, {"cancelled": True}))
        after = []

        def build(reporter):
            reporter.report({"status": "IN_PROGRESS"})
            M["run_command"](reporter, "flutter build appbundle --release", "flutter build appbundle", shell=True)
            after.append("ran on")

        code, reporter, fake_os = self.run_with(server, build)
        self.assertEqual(code, 0)
        self.assertEqual(reporter.stopped, "cancelled")
        self.assertEqual(after, [])
        self.assertEqual(fake_os.kills[0], (5000, signal.SIGTERM))
        self.assertEqual(server.statuses(), ["IN_PROGRESS"])  # no FAILED, nothing after the cancel
        self.assertEqual(len(server.posts), 3)

    def test_stale_reply_stops_the_build(self):
        server = FakeServer(FakeResponse(200, {"stale": True}))
        after = []

        def build(reporter):
            reporter.report({"status": "IN_PROGRESS"})
            after.append("ran on")

        code, reporter, _ = self.run_with(server, build)
        self.assertEqual(code, 0)
        self.assertEqual(reporter.stopped, "stale")
        self.assertEqual(after, [])
        self.assertEqual(len(server.posts), 1)

    def test_stale_heartbeat_between_steps_stops(self):
        server = FakeServer(FakeResponse(200, {}), FakeResponse(200, {"stale": True}))
        fake_os = FakeOS(finish_code=0)

        def build(reporter):
            reporter.report({"status": "IN_PROGRESS"})
            M["run_command"](reporter, "pod install", "pod install", shell=True)

        code, reporter, fake_os = self.run_with(server, build, fake_os)
        self.assertEqual(reporter.stopped, "stale")
        self.assertEqual(fake_os.popen_kwargs, [])  # the command never started
        self.assertEqual(server.statuses(), ["IN_PROGRESS"])

    def test_timeout_reports_failed_once(self):
        M["COMMAND_TIMEOUT_SECONDS"] = 0.2
        M["HEARTBEAT_SECONDS"] = 10
        server = FakeServer()

        def build(reporter):
            reporter.report({"status": "IN_PROGRESS"})
            M["run_command"](reporter, "flutter build ios --release --no-codesign", "flutter build ios", shell=True)

        code, reporter, fake_os = self.run_with(server, build)
        self.assertEqual(code, 1)
        self.assertEqual(fake_os.kills[0], (5000, signal.SIGTERM))
        failed = [p for p in server.posts if p.get("status") == "FAILED"]
        self.assertEqual(len(failed), 1)
        self.assertIn("flutter build ios did not finish within", failed[0]["errorMessage"])
        self.assertEqual(failed[0]["buildId"], "b-123")

    def test_xcodebuild_timeout_raises_command_timeout(self):
        M["HEARTBEAT_SECONDS"] = 10
        M["COMMAND_TIMEOUT_SECONDS"] = 0.2
        server = FakeServer()
        fake_os = FakeOS()
        p1, p2, p3 = self.patched(server, fake_os)
        with p1, p2, p3, self.assertRaises(M["CommandTimeout"]) as caught:
            M["run_xcodebuild"](["xcodebuild", "archive"], reporter=self.reporter(), label="xcodebuild archive")
        self.assertIn("xcodebuild archive did not finish within", str(caught.exception))
        self.assertEqual(fake_os.popen_kwargs[0]["stdout"], subprocess.PIPE)
        self.assertEqual(fake_os.kills[0], (5000, signal.SIGTERM))

    def test_exception_reports_failed_once(self):
        server = FakeServer()

        def build(reporter):
            reporter.report({"status": "IN_PROGRESS"})
            raise ValueError("the keystore is missing")

        code, reporter, _ = self.run_with(server, build)
        self.assertEqual(code, 1)
        self.assertEqual(server.statuses(), ["IN_PROGRESS", "FAILED"])
        self.assertEqual(server.posts[-1]["errorMessage"], "the keystore is missing")
        reporter.fail_once("again")  # a second way out does not report again
        self.assertEqual(server.statuses(), ["IN_PROGRESS", "FAILED"])

    def test_interrupt_reports_failed_once_and_is_raised(self):
        server = FakeServer()

        def build(reporter):
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            self.run_with(server, build)
        self.assertEqual(server.statuses(), ["FAILED"])
        self.assertIn("KeyboardInterrupt", server.posts[0]["errorMessage"])

    def test_no_failed_after_the_final_report(self):
        server = FakeServer()

        def build(reporter):
            reporter.report({"status": "SUCCESS"}, final=True)
            raise OSError("could not delete the folder")

        code, _, _ = self.run_with(server, build)
        self.assertEqual(code, 1)
        self.assertEqual(server.statuses(), ["SUCCESS"])

    def test_failed_report_is_retried(self):
        server = FakeServer(FakeResponse(502, text="bad gateway"), FakeResponse(200, text="not json"),
                            requests.RequestException("connection reset"), FakeResponse(200, {}))
        reporter = self.reporter()
        with mock.patch.object(requests, "post", server.post):
            reporter.report({"status": "IN_PROGRESS"})
        self.assertEqual(len(server.posts), 4)

    def test_client_error_is_not_retried(self):
        server = FakeServer(FakeResponse(400, {"message": "bad"}))
        reporter = self.reporter()
        with mock.patch.object(requests, "post", server.post):
            reporter.report({"status": "IN_PROGRESS"})
        self.assertEqual(len(server.posts), 1)

    def test_no_build_id_sends_no_heartbeats(self):
        server = FakeServer()
        reporter = self.reporter(build_id=None)
        with mock.patch.object(requests, "post", server.post):
            reporter.heartbeat()
            reporter.report({"status": "IN_PROGRESS"})
        self.assertEqual(server.posts, [{"status": "IN_PROGRESS"}])


class ArchiveWrapperTest(unittest.TestCase):
    """Runs the real wrapper script with stand-ins for security and xcodebuild (nothing is built)."""

    def setUp(self):
        self.saved = {k: M[k] for k in ("COMMAND_TIMEOUT_SECONDS", "LEFTOVER_SECONDS", "KILL_GRACE_SECONDS")}
        M["COMMAND_TIMEOUT_SECONDS"] = 20
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        self.script("security", '[ "$1" = find-identity ] && echo "  1 valid identities found"; exit 0')

    def tearDown(self):
        M.update(self.saved)

    def script(self, name, body):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write("#!/bin/bash\n" + body + "\n")
        os.chmod(path, 0o755)
        return path

    def archive(self):
        wrapper = os.path.join(self.dir, "wrapper.sh")
        with open(wrapper, "w") as f:
            f.write(M["xcodebuild_wrapper_script"](os.path.join(self.dir, "k.keychain-db"), "pw"))
        os.chmod(wrapper, 0o755)
        env = dict(os.environ, PATH=self.dir + os.pathsep + os.environ["PATH"])
        started = time.monotonic()
        result = M["run_xcodebuild"]([wrapper, "archive", "-scheme", "Runner"], env=env, label="xcodebuild archive")
        return result, time.monotonic() - started

    def test_finished_archive_ends_at_once(self):
        self.script("xcodebuild", 'echo "$@" > "$(dirname "$0")/args"; echo "** ARCHIVE SUCCEEDED **"')
        result, took = self.archive()
        self.assertEqual(result, (0, ""))
        self.assertLess(took, 8)     # under LEFTOVER_SECONDS: the wrapper itself lets the output go
        with open(os.path.join(self.dir, "args")) as f:
            self.assertEqual(f.read().strip(), "archive -scheme Runner")

    def test_failed_archive_gives_its_code_and_reason(self):
        self.script("xcodebuild", 'echo "error: No profiles for ai.modlix.x"; echo "** ARCHIVE FAILED **"; exit 65')
        result, took = self.archive()
        self.assertEqual(result, (65, "error: No profiles for ai.modlix.x"))
        self.assertLess(took, 8)

    def test_leftover_process_does_not_hold_a_finished_command(self):
        M["LEFTOVER_SECONDS"] = 0.3
        started = time.monotonic()
        result = M["run_xcodebuild"](["bash", "-c", "sleep 60 & echo done"], label="xcodebuild export")
        self.assertEqual(result, (0, ""))
        self.assertLess(time.monotonic() - started, 8)

    def test_hung_archive_still_times_out(self):
        M["COMMAND_TIMEOUT_SECONDS"] = 2
        self.script("xcodebuild", "sleep 60")
        with self.assertRaises(M["CommandTimeout"]):
            self.archive()


class TenantSigningTest(unittest.TestCase):
    """The reason an app on the client's own Apple account gets when it cannot be signed. Real
    certificates and p12 files from openssl; `security` is a stand-in."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = folder.name
        self.profile_cert, self.other_cert = self.cert("one"), self.cert("two")
        self.profile = os.path.join(self.dir, "p.mobileprovision")
        with open(self.profile, "wb") as f:
            f.write(b"signed" + plistlib.dumps({"Name": "CP Profile", "DeveloperCertificates": [self.profile_cert]}) + b"tail")
        self.p12 = os.path.join(self.dir, "c.p12")
        with open(self.p12, "wb") as f:
            f.write(b"x")

    def cert(self, name):
        path = os.path.join(self.dir, name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-keyout", path + ".key",
                        "-outform", "DER", "-out", path, "-subj", f"/CN=Apple Distribution: {name} (TEAM123456)/O=Shop"],
                       check=True, capture_output=True)
        with open(path, "rb") as f:
            return f.read()

    def security(self, valid=(), invalid=(), import_error=None):
        """Puts a `security` on PATH whose keychain holds these certificates."""
        line = lambda c: f'  1) {hashlib.sha1(c).hexdigest().upper()} "Apple Distribution: X (TEAM123456)"'
        good = "\n".join(map(line, valid)) + f"\n  {len(valid)} valid identities found"
        every = "\n".join(map(line, [*valid, *invalid])) + "\n" + good
        for name, text in (("good", good), ("every", every), ("err", import_error or "")):
            with open(os.path.join(self.dir, name), "w") as f:
                f.write(text)
        path = os.path.join(self.dir, "security")
        with open(path, "w") as f:
            f.write(f"""#!/bin/bash
case "$1" in
  find-identity) [ "$2" = -v ] && cat {self.dir}/good || cat {self.dir}/every ;;
  import) if [ -s {self.dir}/err ]; then cat {self.dir}/err >&2; exit 1; fi ;;
esac
""")
        os.chmod(path, 0o755)
        patch = mock.patch.dict(os.environ, {"PATH": self.dir + os.pathsep + os.environ["PATH"]})
        patch.start()
        self.addCleanup(patch.stop)

    def run_import(self):
        return M["import_certificate_to_keychain"](self.dir, self.p12, "pw", "kpw")

    def problem(self, import_problem=None):
        return M["tenant_signing_problem"](self.profile, self.dir, import_problem)

    def test_matching_certificate_is_used_even_after_a_failed_import(self):
        self.security(valid=[self.other_cert, self.profile_cert], import_error="some failure")
        self.assertEqual(self.run_import(), "some failure")
        ok, error, used = M["verify_certificate_in_profile"](self.profile, self.dir, "TEAM123456")
        self.assertEqual((ok, error, used), (True, None, hashlib.sha1(self.profile_cert).hexdigest().upper()))

    def test_good_and_repeated_imports_report_no_problem(self):
        self.security(valid=[self.profile_cert])
        self.assertIsNone(self.run_import())
        self.security(valid=[self.profile_cert], import_error="security: SecKeychainItemImport: The specified item already exists in the keychain.")
        self.assertIsNone(self.run_import())

    def test_mismatch_names_the_profile_and_its_certificate(self):
        self.security(valid=[self.other_cert])
        self.assertFalse(M["verify_certificate_in_profile"](self.profile, self.dir, "TEAM123456")[0])
        text = self.problem(self.run_import())
        self.assertIn("do not match", text)
        self.assertIn('"CP Profile" was made with the certificate "Apple Distribution: one (TEAM123456)" (valid until ', text)
        self.assertNotIn("this machine", text)

    def test_wrong_password_is_not_called_a_mismatch(self):
        self.security(valid=[self.other_cert], import_error="security: SecKeychainItemImport: MAC verification failed during PKCS12 import (wrong password?)")
        text = self.problem(self.run_import())
        self.assertIn("could not be opened with the saved password", text)
        self.assertNotIn("do not match", text)

    def test_expired_certificate_is_named_as_such(self):
        self.security(valid=[self.other_cert], invalid=[self.profile_cert])
        self.assertIn("no longer valid", self.problem(self.run_import()))

    def test_unreadable_profile_still_gives_a_reason(self):
        with open(self.profile, "wb") as f:
            f.write(b"junk")
        self.security(valid=[self.other_cert])
        self.assertIn("do not match. The provisioning profile was made with another certificate", self.problem())


if __name__ == "__main__":
    unittest.main(verbosity=2)

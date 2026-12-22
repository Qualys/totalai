"""Checkpoint and resume (plan), the apply journal, and Windows-safe file handling (offline, stdlib unittest).

Run: python3 -m unittest discover -s tests -v   (from the mcp-to-totalai folder)
"""
import base64, io, json, os, re, shutil, sys, tempfile, time, types, unittest, unittest.mock, urllib.error, urllib.request
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tool"))
import checkpoint                # noqa: E402
import mcp_scan_prep as prep     # noqa: E402
import mcp_detect_to_scan as m2t  # noqa: E402

USER, PASSWORD, TOKEN = "api_user_x", "S3cret-Pa55!", "eyJhbGciOiJSUzI1NiJ9.tok.sig"
OPTS = dict(pod="p1", api="https://api.example", gateway="https://gw.example", user=checkpoint.user_tag(USER),
            days=30, tags=None)


def page(n, nxt=None):
    """A classic detection page with one host; nxt: the next-page URL (WARNING/URL), as the VM API sends it."""
    warn = f"<WARNING><URL>{escape(nxt)}</URL></WARNING>" if nxt else ""
    return (f"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>{n}</ID></HOST></HOST_LIST>{warn}"
            f"</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>").encode()


class FakeQualys:
    """Stands in for urllib.request.urlopen: 3 detection pages chained by WARNING/URL, the gateway login, a search.
    fail_on: the n-th live call raises KeyboardInterrupt (a run killed part way)."""

    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on

    def __call__(self, req, timeout=None, **kw):
        url = req.full_url if hasattr(req, "full_url") else req
        self.calls.append(url)
        if self.fail_on and len(self.calls) == self.fail_on:
            raise KeyboardInterrupt()
        if url.endswith("/auth"):
            return io.BytesIO(TOKEN.encode())
        if "/search" in url:
            return io.BytesIO(b'{"content": []}')
        m = re.search(r"id_min=(\d+)", url)
        n = int(m.group(1)) if m else 1
        nxt = f"https://api.example/api/6.0/fo/asset/host/vm/detection/?action=list&id_min={n + 1}" if n < 3 else None
        return io.BytesIO(page(n, nxt))


def detections():
    auth = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
    return prep.vm_detections("https://api.example", auth, {"action": "list", "qids": "48288"}, "t")


class CheckpointCase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="m2t cp ")          # a space in the path, as on many Windows profiles
        self._urlopen = urllib.request.urlopen
        self._log = prep.log
        prep.log = lambda *a: None
        self.logged = []

    def tearDown(self):
        urllib.request.urlopen = self._urlopen
        prep.log = self._log
        shutil.rmtree(self.dir, ignore_errors=True)

    def cp(self, version="1.6.0", **opts):
        log = lambda *a: self.logged.append(" ".join(map(str, a)))
        return checkpoint.PlanCheckpoint(self.dir, version, dict(OPTS, **opts), log, log)

    def run_plan(self, fake, cp=None, fresh=False):
        """One plan-like run: gateway login, detection pages, a search. -> (checkpoint, pages or None if killed)."""
        urllib.request.urlopen = fake
        cp = cp or self.cp()
        cp.start(fresh)
        cp.install()
        try:
            prep._open(urllib.request.Request("https://gw.example/auth", method="POST", data=(
                f"username={USER}&password={PASSWORD}&token=true").encode()), 60, "auth")
            pages = detections()
            prep._open(urllib.request.Request("https://gw.example/tai/api/1.1/asset/search", method="POST",
                                              data=b'{"size": 1}', headers={"Authorization": f"Bearer {TOKEN}"}),
                       60, "search")
            return cp, pages
        except KeyboardInterrupt:
            return cp, None
        finally:
            cp.uninstall()

    def files(self):
        out = []
        for root, _, names in os.walk(self.dir):
            out += [os.path.join(root, n) for n in names]
        return out


class RoundTrip(CheckpointCase):
    def test_write_read_round_trip(self):
        cp, pages = self.run_plan(FakeQualys())
        self.assertEqual(len(pages), 3)
        self.assertTrue(os.path.isfile(cp.path))
        with open(cp.path, encoding="utf-8") as f:
            d = json.load(f)
        self.assertEqual((d["tool"], d["version"], d["command"], d["pages"]), ("mcp-to-totalai", "1.6.0", "plan", 4))
        cp2 = self.cp()
        started = cp2.start()
        self.assertTrue(cp2.resumed)
        self.assertEqual(started, cp.run_started)              # time-based filters stay the same on resume
        self.assertEqual(len(cp2.responses), 4)                # 3 pages + the search, never the login
        self.assertTrue(any("resuming from checkpoint written" in x and "4 pages done" in x for x in self.logged))

    def test_replay_gives_the_same_answers_without_calls(self):
        _, first = self.run_plan(FakeQualys())
        fake = FakeQualys()
        _, again = self.run_plan(fake)
        self.assertEqual(first, again)
        self.assertEqual(fake.calls, ["https://gw.example/auth"])   # only the login goes out


class Resume(CheckpointCase):
    def test_resume_skips_completed_pages(self):
        full = self.run_plan(FakeQualys())[1]
        shutil.rmtree(self.dir)
        os.makedirs(self.dir)
        killed = FakeQualys(fail_on=4)                         # login, page 1, page 2, then killed on page 3
        cp, pages = self.run_plan(killed)
        self.assertIsNone(pages)
        self.assertEqual(len(cp.responses), 2)
        resumed = FakeQualys()
        cp2, pages = self.run_plan(resumed)
        self.assertEqual(pages, full)                          # same result as an uninterrupted run
        self.assertEqual([u for u in resumed.calls if "detection" in u],
                         ["https://api.example/api/6.0/fo/asset/host/vm/detection/?action=list&id_min=3"])
        self.assertEqual(cp2.replayed, 2)

    def test_clock_is_pinned_to_the_first_run(self):
        t0 = 1_800_000_000.0
        cp = self.cp()
        cp.now = lambda: t0
        cp.start()
        cp2 = self.cp()
        cp2.now = lambda: t0 + 3600
        self.assertEqual(cp2.start(), t0)                       # resumed run keeps the first run's start time
        old = m2t.RUN_NOW
        try:
            m2t.RUN_NOW = t0
            fmt = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
            self.assertEqual(m2t.found_since(types.SimpleNamespace(days=30)), fmt(t0 - 30 * 86400))
            self.assertEqual(prep.hld_windows(30)[0][1], fmt(t0 - 60))
        finally:
            m2t.RUN_NOW = old


class Ignored(CheckpointCase):
    def test_fingerprint_mismatch_ignores_checkpoint(self):
        self.run_plan(FakeQualys())
        fake = FakeQualys()
        cp, pages = self.run_plan(fake, cp=self.cp(days=7))
        self.assertFalse(cp.resumed)
        self.assertEqual(len([u for u in fake.calls if "detection" in u]), 3)
        self.assertTrue(any("ignored, starting fresh" in x and "days" in x for x in self.logged))

    def test_other_user_does_not_resume(self):
        self.run_plan(FakeQualys())
        cp = self.cp(user=checkpoint.user_tag("someone_else"))
        cp.start()
        self.assertFalse(cp.resumed)

    def test_version_mismatch_ignores_checkpoint(self):
        self.run_plan(FakeQualys())
        cp = self.cp(version="1.6.1")
        cp.start()
        self.assertFalse(cp.resumed)
        self.assertEqual(cp.responses, {})
        self.assertTrue(any("written by version 1.6.0, this is 1.6.1" in x for x in self.logged))

    def test_fresh_deletes_checkpoint(self):
        cp, _ = self.run_plan(FakeQualys())
        n_before = len(os.listdir(cp.dir))
        self.assertEqual(n_before, 4)
        fake = FakeQualys()
        cp2, pages = self.run_plan(fake, fresh=True)
        self.assertFalse(cp2.resumed)
        self.assertEqual(len([u for u in fake.calls if "detection" in u]), 3)
        self.assertTrue(any("--fresh" in x for x in self.logged))

    def test_corrupt_checkpoint_starts_fresh(self):
        cp, _ = self.run_plan(FakeQualys())
        with open(cp.path, "w", encoding="utf-8") as f:
            f.write('{"tool": "mcp-to-totalai", "format": 1, "vers')
        cp2 = self.cp()
        cp2.start()
        self.assertFalse(cp2.resumed)
        self.assertEqual(os.listdir(cp2.dir) if os.path.isdir(cp2.dir) else [], [])
        self.assertTrue(any("unreadable" in x for x in self.logged))

    def test_missing_saved_answer_starts_fresh(self):
        cp, _ = self.run_plan(FakeQualys())
        os.remove(os.path.join(cp.dir, sorted(os.listdir(cp.dir))[0]))
        cp2 = self.cp()
        cp2.start()
        self.assertFalse(cp2.resumed)

    def test_old_checkpoint_is_not_used(self):
        cp = self.cp()
        cp.now = lambda: 1_000_000.0
        cp.start()
        cp2 = self.cp()
        cp2.now = lambda: 1_000_000.0 + (checkpoint.MAX_AGE_DAYS + 1) * 86400
        cp2.start()
        self.assertFalse(cp2.resumed)


class Completion(CheckpointCase):
    def test_completion_deletes_checkpoint(self):
        cp, _ = self.run_plan(FakeQualys())
        cp.complete()
        self.assertFalse(os.path.exists(cp.path))
        self.assertFalse(os.path.exists(cp.dir))
        self.assertIsNot(urllib.request.urlopen, cp.urlopen)

    def test_keep_leaves_it_for_the_next_run(self):
        cp, _ = self.run_plan(FakeQualys())
        cp.keep("incomplete")
        self.assertTrue(os.path.exists(cp.path))


class NoSecrets(CheckpointCase):
    def test_no_secret_in_checkpoint(self):
        self.run_plan(FakeQualys())
        b64 = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        for fn in self.files():
            with open(fn, "rb") as f:
                blob = f.read()
            for secret in (USER, PASSWORD, TOKEN, b64, "Authorization", "Bearer"):
                with self.subTest(file=os.path.basename(fn), secret=secret[:6]):
                    self.assertNotIn(secret.encode(), blob)

    def test_login_and_writes_are_never_saved(self):
        self.assertFalse(checkpoint.cacheable("POST", "https://gw.example/auth"))
        self.assertFalse(checkpoint.cacheable("POST", "https://gw.example/auth/"))
        self.assertFalse(checkpoint.cacheable("POST", "https://gw.example/tai/api/1.1/asset/"))
        self.assertFalse(checkpoint.cacheable("POST", "https://gw.example/tai/api/1.1/scan/launch"))
        self.assertTrue(checkpoint.cacheable("POST", "https://gw.example/tai/api/1.1/asset/search"))
        self.assertTrue(checkpoint.cacheable("POST", "https://gw.example/vmrs/api/1.0/host/list/detections"))
        self.assertTrue(checkpoint.cacheable("GET", "https://api.example/api/6.0/fo/asset/host/vm/detection/?a=1"))

    def test_failed_answers_are_not_saved(self):
        def fail(req, timeout=None, **kw):
            raise urllib.error.HTTPError(req.full_url, 503, "x", {}, io.BytesIO(b""))
        urllib.request.urlopen = fail
        cp = self.cp()
        cp.start()
        cp.install()
        try:
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(urllib.request.Request("https://api.example/x"))
        finally:
            cp.uninstall()
        self.assertEqual(cp.responses, {})

    def test_plan_options_hold_no_credentials(self):
        a = types.SimpleNamespace(ids=None, ips="10.0.0.0-10.0.0.9", tags="A", from_xml=None, vm_api="auto",
                                  scan_years=1, days=30, min_confidence="likely", appliance=None, scanner_tag=None,
                                  scanner="auto", no_csam=False, no_scanner_history=False, verdicts=None)
        o = json.dumps(m2t.plan_options(a, "p1", "https://api.example", "https://gw.example", USER))
        self.assertNotIn(USER, o)
        self.assertNotIn(PASSWORD, o)
        self.assertIn(checkpoint.user_tag(USER), o)


class ApplyJournalTests(CheckpointCase):
    def journal(self, **opts):
        return checkpoint.ApplyJournal(os.path.join(self.dir, "mcp.apply.checkpoint.json"), "1.6.0",
                                       dict(csv="mcp.csv", gateway="https://gw.example", **opts),
                                       lambda *a: self.logged.append(" ".join(map(str, a))))

    def test_records_each_change_and_resumes(self):
        j = self.journal()
        self.assertEqual(j.start(), [])
        j.record(dict(csv_row=2, url="http://h1:8000", action="create", asset_id="11", scan_id="21", token="x"))
        j.record(dict(csv_row=3, url="http://h2:8000", action="create", asset_id=None, error="HTTP 500"))
        done = self.journal().start()
        self.assertEqual([(e["csv_row"], e["asset_id"]) for e in done], [(2, "11")])   # nothing was created for row 3
        self.assertNotIn("token", done[0])
        self.assertTrue(any("1 completed change(s)" in x for x in self.logged))

    def test_other_options_and_fresh(self):
        j = self.journal()
        j.start()
        j.record(dict(csv_row=2, url="http://h1:8000", action="create", asset_id="11"))
        self.assertEqual(self.journal(no_scan=True).start(), [])
        j.start()
        j.record(dict(csv_row=2, url="http://h1:8000", action="create", asset_id="11"))
        self.assertEqual(self.journal().start(fresh=True), [])
        self.assertFalse(os.path.exists(j.path))

    def test_merge_marks_done_rows_and_never_repeats_a_create(self):
        rows = [dict(url="http://h1:8000", action="create", name="one", scanner_type="EXTERNAL", result="PLANNED"),
                dict(url="http://h2:8000", action="create", name="two", scanner_type="EXTERNAL", result="PLANNED")]
        done = [dict(csv_row=2, url="http://h1:8000", action="create", asset_id="11", scan_id="21",
                     scan_status="QUEUED", scan_date="", error="", totalai_scanner="")]
        with unittest.mock.patch.object(m2t.totalai, "existing_mcp_assets", return_value={}), \
                unittest.mock.patch.object(m2t, "log"):
            merged = m2t.merge_journal("https://gw.example", "tok", rows, done, ("p1", "https://a", "https://g"))
            self.assertEqual([(r["action"], r["result"], r["totalai_asset_id"]) for r in merged],
                             [("skip", "CREATED + SCANNED", "11"), ("create", "PLANNED", "")])
            again = m2t.plan_from_csv("https://gw.example", "tok", merged)
        self.assertEqual([p["action"] for p in again], ["skip", "create"])

    def test_merge_created_asset_with_failed_scan_becomes_rescan(self):
        rows = [dict(url="http://h1:8000", action="create", name="one", scanner_type="EXTERNAL", result="PLANNED")]
        done = [dict(csv_row=2, url="http://h1:8000", action="create", asset_id="11", scan_id="",
                     error="scan launch: HTTP 500")]
        with unittest.mock.patch.object(m2t.totalai, "existing_mcp_assets",
                                        return_value={"http://h1:8000": {"id": 11, "name": "one"}}), \
                unittest.mock.patch.object(m2t, "log"):
            merged = m2t.merge_journal("https://gw.example", "tok", rows, done, ("p1", "https://a", "https://g"))
            again = m2t.plan_from_csv("https://gw.example", "tok", merged)
        self.assertEqual((merged[0]["action"], merged[0]["result"]), ("rescan", "FAILED"))
        self.assertEqual(again[0]["action"], "reuse")            # scans asset 11; does not create it again


class WindowsSafeFiles(CheckpointCase):
    def test_atomic_write_replaces_existing_file(self):
        p = os.path.join(self.dir, "sub dir", "x.json")
        checkpoint.atomic_write(p, b"one")
        checkpoint.atomic_write(p, b"two")
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"two")
        self.assertEqual(os.listdir(os.path.dirname(p)), ["x.json"])   # no temporary file left behind

    def test_csv_is_utf8_with_crlf_rows_and_reads_back(self):
        p = os.path.join(self.dir, "out folder", "mcp-1.csv")
        with unittest.mock.patch.object(m2t, "log"):
            m2t.save(p, [dict(url="http://h:1", action="create", name="Café – München")], ["url", "action", "name"])
        with open(p, "rb") as f:
            raw = f.read()
        self.assertIn("Café – München".encode("utf-8"), raw)
        self.assertTrue(raw.endswith(b"\r\n") and b"\r\r\n" not in raw)
        self.assertEqual(m2t.read_csv(p)[0]["name"], "Café – München")

    def test_csv_locked_by_another_program(self):
        with unittest.mock.patch.object(checkpoint, "atomic_write", side_effect=PermissionError(13, "denied")), \
                unittest.mock.patch.object(m2t, "log"):
            with self.assertRaises(SystemExit) as e:
                m2t.save(os.path.join(self.dir, "a.csv"), [dict(url="u")], ["url"])
        self.assertIn("open in another program", str(e.exception.code))

    def test_plan_checkpoint_lives_in_the_csv_folder(self):
        cp = checkpoint.PlanCheckpoint(os.path.join(self.dir, "my out"), "1.6.0", OPTS)
        self.assertEqual(os.path.dirname(cp.path), os.path.join(self.dir, "my out"))
        cp.start()
        self.assertTrue(os.path.isfile(cp.path))


class Launchers(unittest.TestCase):
    """run.ps1 offers the same commands as run.sh."""

    def read(self, name):
        with open(os.path.join(HERE, "..", name), encoding="utf-8") as f:
            return f.read()

    def test_same_commands(self):
        sh, ps = self.read("run.sh"), self.read("run.ps1")
        self.assertIn("check|plan|apply|status)", sh)
        for cmd in ("check", "plan", "apply", "status"):
            self.assertRegex(ps, rf"'{cmd}'")
        for flag in ("--env-file", "--version", "ENV_FILE", "QUALYS_USER", "QUALYS_USERNAME"):
            self.assertIn(flag, ps)

    def test_checkpoints_are_git_ignored(self):
        gi = self.read(".gitignore")
        self.assertIn("*.checkpoint.json", gi)
        self.assertIn("*.checkpoint.d/", gi)


if __name__ == "__main__":
    unittest.main()

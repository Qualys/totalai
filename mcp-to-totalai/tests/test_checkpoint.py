"""Checkpoint and resume (plan), the apply journal, and Windows-safe file handling (offline, stdlib unittest).

Run: python3 -m unittest discover -s tests -v   (from the mcp-to-totalai folder)
"""
import base64, io, json, os, re, shutil, sys, tempfile, time, types, unittest, unittest.mock, urllib.error, \
    urllib.parse, urllib.request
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
        self.assertEqual((d["tool"], d["version"], d["command"]), ("mcp-to-totalai", "1.6.0", "plan"))
        cp2 = self.cp()
        started = cp2.start()
        self.assertTrue(cp2.resumed)
        self.assertEqual(started, cp.run_started)              # time-based filters stay the same on resume
        self.assertEqual(len(cp2.responses), 4)                # 3 pages + the search, never the login
        self.assertTrue(any("resuming from checkpoint" in x and "4 pages done" in x for x in self.logged))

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
    def test_other_options_do_not_resume_and_do_not_clobber(self):
        first, _ = self.run_plan(FakeQualys())
        fake = FakeQualys()
        cp, pages = self.run_plan(fake, cp=self.cp(days=7))
        self.assertFalse(cp.resumed)
        self.assertEqual(len([u for u in fake.calls if "detection" in u]), 3)
        self.assertNotEqual(cp.path, first.path)                # one checkpoint per option set
        again = self.cp()
        again.start()
        self.assertTrue(again.resumed)                          # the first plan's checkpoint is still there
        self.assertEqual(len(again.responses), 4)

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
        self.assertEqual(n_before, 5)                           # 4 answers + answers.log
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

    def test_missing_saved_answer_is_asked_again(self):
        cp, full = self.run_plan(FakeQualys())
        gone = sorted(e["file"] for e in cp.responses.values())[0]
        os.remove(os.path.join(cp.dir, gone))
        fake = FakeQualys()
        cp2, pages = self.run_plan(fake)
        self.assertTrue(cp2.resumed)
        self.assertEqual(pages, full)
        self.assertEqual(cp2.replayed, 3)                       # the other 3 answers are reused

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

    def test_fresh_discards_the_record(self):
        j = self.journal()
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


class Responder:
    """A fake urlopen driven by a function(url, method, body) -> bytes (or an exception to raise). Records calls."""

    def __init__(self, fn):
        self.fn, self.calls = fn, []

    def __call__(self, req, timeout=None, **kw):
        method, url, body = checkpoint._request_parts(req)
        self.calls.append((method, url, body))
        out = self.fn(url, method, body)
        if isinstance(out, BaseException):
            raise out
        return io.BytesIO(out)


def req(url, body=None):
    return urllib.request.Request(url, method="POST" if body is not None else "GET", data=body)


class ExpiryAfterResume(CheckpointCase):
    """Finding 1: the 7-day limit counts from the first run, not from the last write."""

    def test_resumed_runs_do_not_keep_an_old_checkpoint_alive(self):
        clock = [1_000_000.0]
        log = lambda *a: self.logged.append(" ".join(map(str, a)))
        urllib.request.urlopen = Responder(lambda u, m, b: page(1))
        starts, resumed = [], []
        for day in (0, 3, 6, 9):
            clock[0] = 1_000_000.0 + day * 86400
            cp = checkpoint.PlanCheckpoint(self.dir, "1.6.0", OPTS, log, log, now=lambda: clock[0])
            starts.append(cp.start())
            resumed.append(cp.resumed)
            cp.install()
            try:                                             # each run reads and saves one more answer
                urllib.request.urlopen(req(f"https://api.example/api/6.0/fo/asset/host/vm/detection/?d={day}"))
            finally:
                cp.keep("incomplete")
        self.assertEqual(resumed, [False, True, True, False])
        self.assertEqual(starts[:3], [1_000_000.0] * 3)
        self.assertEqual(starts[3], 1_000_000.0 + 9 * 86400)    # day 9: started over with today's clock
        self.assertTrue(any("first run started more than 7 days ago" in x for x in self.logged))


class OnlyAcceptedAnswersAreSaved(CheckpointCase):
    """Finding 2: error envelopes, garbled answers and answers of a failed batch are never replayed."""

    def run_once(self, fn, call):
        fake = Responder(fn)
        urllib.request.urlopen = fake
        cp = self.cp()
        cp.start()
        cp.install()
        try:
            return cp, fake, call()
        except (prep.VMApiError, SystemExit) as e:
            return cp, fake, e
        finally:
            cp.keep("test")

    def test_error_envelopes_are_not_saved(self):
        bodies = [b'{"status":"error","errorCode":"X"}', b'{"responseCode":"INVALID_REQUEST"}',
                  b"<SIMPLE_RETURN><RESPONSE><CODE>1960</CODE><TEXT>busy</TEXT></RESPONSE></SIMPLE_RETURN>",
                  b"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>", b'{"content": [1, 2', b"<html>oops"]
        for body in bodies:
            with self.subTest(body=body[:20]):
                cp, _, _ = self.run_once(lambda u, m, b: body,
                                         lambda: urllib.request.urlopen(req("https://gw.example/x/search", b"{}")).read())
                self.assertEqual(cp.responses, {})
                cp.delete()

    def test_reviewer_scenario_error_page_is_asked_again_every_run(self):
        fake_calls = 0
        for _ in range(3):
            cp, fake, body = self.run_once(lambda u, m, b: b'{"status":"error","errorCode":"X"}',
                                           lambda: urllib.request.urlopen(
                                               req("https://gw.example/vmrs/api/1.0/host/list/detections", b"{}")).read())
            fake_calls += len(fake.calls)
        self.assertEqual(fake_calls, 3)                         # live every time, never replayed

    def test_garbled_xml_is_a_handled_batch_failure_and_not_saved(self):
        auth = base64.b64encode(b"u:p").decode()
        cp, fake, e = self.run_once(lambda u, m, b: b"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST",
                                    lambda: prep.vm_detections("https://api.example", auth, {"action": "list"}, "t",
                                                               fatal=False))
        self.assertIsInstance(e, prep.VMApiError)
        self.assertIn("not valid XML", str(e))
        self.assertEqual(cp.responses, {})

    def test_a_failed_batch_drops_what_it_saved(self):
        def fn(u, m, b):                                         # page 1 fine, page 2 an error envelope
            if "id_min=2" in u:
                return b"<SIMPLE_RETURN><RESPONSE><CODE>999</CODE><TEXT>x</TEXT></RESPONSE></SIMPLE_RETURN>"
            return page(1, "https://api.example/api/6.0/fo/asset/host/vm/detection/?action=list&id_min=2")
        auth = base64.b64encode(b"u:p").decode()

        def call():
            with checkpoint.batch():
                return prep.vm_detections("https://api.example", auth, {"action": "list"}, "t", fatal=False)
        cp, fake, e = self.run_once(fn, call)
        self.assertIsInstance(e, prep.VMApiError)
        self.assertEqual(cp.responses, {})                       # page 1 was saved, then dropped with its batch
        self.assertEqual([x for x in os.listdir(cp.dir) if x.endswith(".bin")], [])
        cp2 = self.cp()
        cp2.start()
        self.assertEqual(cp2.responses, {})                       # the drop survives a restart

    def test_failed_batch_is_recorded_as_failed_and_asked_live_on_rerun(self):
        state = {"bad": True}

        def fn(u, m, b):
            if "ids=301" in u and state["bad"]:
                return b"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE"     # garbled 200 for batch 2
            n = 1 if "ids=1%2C" in u or "ids=1," in u else 301
            return page(n)
        ids = [str(i) for i in range(1, 601)]
        auth = base64.b64encode(b"u:p").decode()
        call = lambda: m2t.detections("https://api.example", auth, "48288", "detections", ids=ids, fatal=False)
        with unittest.mock.patch.object(m2t, "err"):
            m2t.FAILED.clear()
            cp, fake, pages = self.run_once(fn, call)
            self.assertEqual(len(pages), 1)
            self.assertEqual(len(m2t.FAILED), 1)
            self.assertEqual(len(cp.responses), 1)               # only the good batch
            state["bad"] = False
            m2t.FAILED.clear()
            cp2, fake2, pages2 = self.run_once(fn, call)
        self.assertEqual(len(pages2), 2)
        self.assertEqual(m2t.FAILED, [])
        self.assertEqual(len(fake2.calls), 1)                    # batch 1 replayed, batch 2 asked live
        self.assertIn("ids=301", fake2.calls[0][1])


HLD = "https://gw.example/vmrs/api/1.0/host/list/detections"


def hld_page(n, last):
    d = {"status": "success", "totalPages": 3, "hostListDetections": {"hostList": [{"id": n}]},
         "nextPageRef": None if last else f"/vmrs/api/1.0/host/list/detections?cursor=c{n + 1}-{time.time_ns()}"}
    return json.dumps(d).encode()


class StatefulCursors(CheckpointCase):
    """Finding 3: a chain that follows a stateful cursor is saved only when complete, never replayed in part."""

    def hld_fn(self, kill_at=None):
        seen = []

        def fn(u, m, b):
            seen.append(u)
            if kill_at and len(seen) == kill_at:
                return KeyboardInterrupt()
            n = 1 if m == "POST" else int(re.search(r"cursor=c(\d+)", u).group(1))
            return hld_page(n, n == 3)
        return fn

    def walk(self, fake):
        """Follow the chain like prep.hld_detections does -> page numbers read."""
        urllib.request.urlopen = fake
        cp = self.cp()
        cp.start()
        cp.install()
        got = []
        try:
            d = json.loads(urllib.request.urlopen(req(HLD, b'{"q": 1}')).read())
            while True:
                got.append(d["hostListDetections"]["hostList"][0]["id"])
                if not d.get("nextPageRef"):
                    return cp, got
                d = json.loads(urllib.request.urlopen(req(urllib.parse.urljoin(HLD, d["nextPageRef"]))).read())
        except KeyboardInterrupt:
            return cp, None
        finally:
            cp.keep("test")

    def test_cursor_chain_killed_part_way_saves_nothing(self):
        cp, got = self.walk(Responder(self.hld_fn(kill_at=3)))
        self.assertIsNone(got)
        self.assertEqual(cp.responses, {})                       # pages 1-2 not saved: the chain was not complete
        fake = Responder(self.hld_fn())
        cp2, got = self.walk(fake)
        self.assertEqual(got, [1, 2, 3])
        self.assertEqual([m for m, _, _ in fake.calls], ["POST", "GET", "GET"])   # whole chain read live again
        self.assertEqual(cp2.replayed, 0)

    def test_complete_chain_is_replayed_whole(self):
        self.walk(Responder(self.hld_fn()))
        fake = Responder(self.hld_fn())
        cp, got = self.walk(fake)
        self.assertEqual(got, [1, 2, 3])
        self.assertEqual(fake.calls, [])
        self.assertEqual(cp.replayed, 3)

    def test_continuation_without_its_chain_is_never_saved(self):
        urllib.request.urlopen = Responder(lambda u, m, b: hld_page(2, True))
        cp = self.cp()
        cp.start()
        cp.install()
        try:
            urllib.request.urlopen(req(HLD + "?cursor=c2-old")).read()
        finally:
            cp.keep("test")
        self.assertEqual(cp.responses, {})

    def scroll_fn(self, total=3):
        """A TotalAI-like search: one item per page, scrollInfo on every page, an empty page after the last item."""
        def fn(u, m, b):
            s = json.loads(b).get("scrollInfo")
            k = int(s["n"]) if s else 0
            items = [{"id": k, "url": f"http://h{k}:1"}] if k < total else []
            return json.dumps({"content": items, "totalElements": total, "scrollInfo": {"n": k + 1}}).encode()
        return fn

    def scroll_walk(self, fake, stop_at_total=False, kill_after=None):
        url = "https://gw.example/tai/api/1.1/asset/search"
        urllib.request.urlopen = fake
        cp = self.cp()
        cp.start()
        cp.install()
        out, scroll = [], None
        try:
            while True:
                body = {"size": 1, **({"scrollInfo": scroll} if scroll else {})}
                d = json.loads(urllib.request.urlopen(req(url, json.dumps(body).encode())).read())
                out += d["content"]
                scroll = d["scrollInfo"]
                if kill_after and len(out) == kill_after:
                    return cp, None
                if not d["content"] or (stop_at_total and len(out) >= d["totalElements"]):
                    return cp, out
        finally:
            cp.keep("test")

    def test_scroll_chain_is_saved_only_after_its_empty_page(self):
        cp, _ = self.scroll_walk(Responder(self.scroll_fn()), kill_after=2)
        self.assertEqual(cp.responses, {})
        cp, out = self.scroll_walk(Responder(self.scroll_fn()))
        self.assertEqual(len(cp.responses), 4)                   # 3 pages + the empty page that ends the scroll
        fake = Responder(self.scroll_fn())
        cp, out2 = self.scroll_walk(fake)
        self.assertEqual((out2, fake.calls), (out, []))

    def test_scroll_that_stops_at_total_elements_is_not_saved(self):
        """A caller that stops at totalElements never sends the tail: the chain is not saved, and another caller
        that asks for the tail later in the same run (exp3) does not continue a replayed head with an old cursor."""
        cp, out = self.scroll_walk(Responder(self.scroll_fn()), stop_at_total=True)
        self.assertEqual(len(out), 3)
        self.assertEqual(cp.responses, {})
        self.assertEqual(cp.pending, {})                        # unfinished chain dropped at the end of the run

    def test_reviewer_scenario_existing_assets_tail_after_total(self):
        """exp3: totalai.existing_mcp_assets asks once more after totalElements; a resumed run must not send that
        tail with the first run's cursor."""
        from server import totalai
        live = []

        def fn(u, m, b):
            s = json.loads(b).get("scrollInfo")
            live.append(s)
            items = [] if s else [{"id": 1, "url": "http://a:1"}, {"id": 2, "url": "http://b:1"}]
            return json.dumps({"content": items, "totalElements": 2, "scrollInfo": {"t": "S1"}}).encode()
        for run in (1, 2):
            urllib.request.urlopen = Responder(fn)
            cp = self.cp()
            cp.start()
            cp.install()
            try:
                with unittest.mock.patch.object(totalai, "log", lambda *a: None, create=True):
                    self.assertEqual(len(totalai.existing_mcp_assets("https://gw.example", "tok")), 2)
            finally:
                cp.keep("test")
            if run == 1:
                self.assertEqual(live, [None, {"t": "S1"}])
                live.clear()
        self.assertEqual(live, [])                               # run 2: the whole chain replayed, nothing live

    def test_unfinished_chain_is_dropped_when_the_endpoint_is_asked_again(self):
        urllib.request.urlopen = Responder(self.scroll_fn())
        cp = self.cp()
        cp.start()
        cp.install()
        url = "https://gw.example/tai/api/1.1/asset/search"
        try:
            urllib.request.urlopen(req(url, b'{"size": 1}')).read()                 # head, then the caller stops
            self.assertEqual(len(cp.pending), 1)
            urllib.request.urlopen(req(url, b'{"size": 1, "q": 2}')).read()          # a new chain on that endpoint
            self.assertEqual(len(cp.pending), 1)                                     # only the new one is held
        finally:
            cp.keep("test")

    def test_stateless_cursors_stay_cached(self):
        cp, _ = self.run_plan(FakeQualys(fail_on=4))             # classic id_min paging, killed on page 3
        self.assertEqual(len(cp.responses), 2)

    def test_appliance_lists_are_never_saved(self):
        self.assertFalse(checkpoint.cacheable(
            "GET", "https://api.example/api/3.0/fo/appliance/?action=list&output_mode=full"))
        self.assertFalse(checkpoint.cacheable("POST", "https://gw.example/tas/rest/appliance/1.0/search"))


class InterruptKeepsCheckedPages(CheckpointCase):
    """Re-review B: Ctrl+C inside a batch keeps the pages already saved (each was checked); an error drops them."""

    def pages_in_batch(self, exc):
        urllib.request.urlopen = Responder(lambda u, m, b: page(1))
        cp = self.cp()
        cp.start()
        cp.install()
        try:
            with checkpoint.batch():
                for i in range(50):                                # 50 classic id_min pages of an --ips range
                    urllib.request.urlopen(f"https://api.example/api/6.0/fo/asset/host/vm/detection/?ips=x&id_min={i}")
                raise exc
        except BaseException:
            pass
        finally:
            cp.keep("test")
        again = self.cp()
        again.start()
        return len(again.responses)

    def test_reviewer_scenario_ctrl_c_keeps_pages(self):
        self.assertEqual(self.pages_in_batch(KeyboardInterrupt()), 50)

    def test_exit_keeps_pages(self):
        self.assertEqual(self.pages_in_batch(SystemExit(1)), 50)

    def test_error_drops_the_batch(self):
        self.assertEqual(self.pages_in_batch(prep.VMApiError("HTTP 500")), 0)


class AnswersLogAppend(CheckpointCase):
    def test_append_after_a_cut_line_starts_a_new_line(self):
        cp, _ = self.run_plan(FakeQualys(fail_on=3))             # login, page 1, killed on page 2
        with open(cp.log_path, "a", encoding="utf-8") as f:
            f.write('{"add": "cut-0", "fi')                        # kill -9 in the middle of an append
        cp2, pages = self.run_plan(FakeQualys())
        self.assertEqual(len(pages), 3)
        with open(cp2.log_path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertEqual(lines[1], '{"add": "cut-0", "fi')
        cp3 = self.cp()
        cp3.start()
        self.assertEqual(len(cp3.responses), 4)                   # page 1 + pages 2-3 + search, nothing swallowed


class ApplyJournalGate(CheckpointCase):
    """Finding 4: the apply journal is tied to CSV + gateway + user only, never expires, is never silently dropped."""

    def journal(self, version="1.6.0", now=time.time, **opts):
        o = dict(csv="mcp.csv", gateway="https://gw.example", user=checkpoint.user_tag(USER))
        o.update(opts)
        log = lambda *a: self.logged.append(" ".join(map(str, a)))
        return checkpoint.ApplyJournal(os.path.join(self.dir, "mcp.apply.checkpoint.json"), version, o, log, log,
                                       now=now)

    def recorded(self):
        j = self.journal(now=lambda: 1_000_000.0)
        j.start()
        j.record(dict(csv_row=2, url="http://h1:8000", action="create", asset_id="11", scan_id="21"))
        return j

    def test_other_version_options_and_age_still_resume(self):
        self.recorded()
        later = lambda: 1_000_000.0 + 90 * 86400                  # 90 days later, another version
        done = self.journal(version="1.7.0", now=later).start()
        self.assertEqual([e["asset_id"] for e in done], ["11"])

    def test_reviewer_scenario_auth_type_change(self):
        self.recorded()
        # cmd_apply passes only csv, gateway and user: --auth-type / --no-scan no longer change the gate
        src = open(os.path.join(HERE, "..", "tool", "mcp_detect_to_scan.py"), encoding="utf-8").read()
        call = src[src.index("checkpoint.ApplyJournal("):src.index("done_before = journal.start")]
        self.assertNotIn("auth_type", call)
        self.assertNotIn("no_scan", call)
        self.assertEqual(len(self.journal().start()), 1)

    def test_csv_reached_by_another_path_still_resumes(self):
        """Re-review C: a moved out/ folder, /tmp vs /private/tmp or a UNC path vs a mapped drive is not a conflict."""
        self.recorded()
        self.assertEqual(len(self.journal(csv="/private/tmp/out/mcp.csv").start()), 1)
        src = open(os.path.join(HERE, "..", "tool", "mcp_detect_to_scan.py"), encoding="utf-8").read()
        call = src[src.index("checkpoint.ApplyJournal("):src.index("done_before = journal.start")]
        self.assertNotIn("csv=", call)

    def test_other_user_or_gateway_stops_and_keeps_the_record(self):
        j = self.recorded()
        for other in (dict(user=checkpoint.user_tag("someone_else")), dict(gateway="https://gw2.example")):
            with self.subTest(other=list(other)):
                with self.assertRaises(SystemExit) as e:
                    self.journal(**other).start()
                self.assertIn("--fresh", str(e.exception.code))
                self.assertTrue(os.path.exists(j.path))

    def test_unreadable_record_is_kept_aside(self):
        j = self.recorded()
        with open(j.path, "w", encoding="utf-8") as f:
            f.write("{garbage")
        self.assertEqual(self.journal().start(), [])
        self.assertTrue(os.path.exists(j.path + ".unreadable"))


class FailedWritesDoNotStopTheRun(CheckpointCase):
    """Finding 5: os.replace is retried; a checkpoint write that still fails is a warning, never the end of a run."""

    def test_replace_retries_on_permission_error(self):
        real, tries = os.replace, []

        def flaky(a, b):
            tries.append(1)
            if len(tries) < 3:
                raise PermissionError(13, "in use")
            real(a, b)
        p = os.path.join(self.dir, "x.json")
        with unittest.mock.patch.object(checkpoint.os, "replace", flaky), \
                unittest.mock.patch.object(checkpoint.time, "sleep"):
            checkpoint.atomic_write(p, b"ok")
        self.assertEqual(len(tries), 3)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"ok")

    def test_replace_gives_up_after_a_few_tries(self):
        with unittest.mock.patch.object(checkpoint.os, "replace", side_effect=PermissionError(13, "in use")), \
                unittest.mock.patch.object(checkpoint.time, "sleep"):
            with self.assertRaises(PermissionError):
                checkpoint.atomic_write(os.path.join(self.dir, "x.json"), b"ok")
        self.assertEqual([x for x in os.listdir(self.dir) if x.endswith(".part")], [])

    def test_plan_carries_on_when_the_checkpoint_cannot_be_written(self):
        with unittest.mock.patch.object(checkpoint, "atomic_write", side_effect=PermissionError(13, "denied")):
            cp, pages = self.run_plan(FakeQualys())
        self.assertEqual(len(pages), 3)                          # the run itself is unaffected
        self.assertEqual(sum("could not write the checkpoint" in x for x in self.logged), 1)   # warned once

    def test_saved_answer_write_failure_is_a_warning(self):
        urllib.request.urlopen = FakeQualys()
        cp = self.cp()
        cp.start()
        cp.install()
        try:
            with unittest.mock.patch.object(checkpoint, "atomic_write", side_effect=OSError(28, "disk full")):
                pages = detections()
        finally:
            cp.uninstall()
        self.assertEqual(len(pages), 3)
        self.assertEqual(cp.responses, {})
        self.assertTrue(any("could not write the checkpoint" in x for x in self.logged))

    def test_apply_record_failure_is_a_warning(self):
        log = lambda *a: self.logged.append(" ".join(map(str, a)))
        j = checkpoint.ApplyJournal(os.path.join(self.dir, "a.apply.checkpoint.json"), "1.6.0", dict(csv="a"), log, log)
        j.start()
        with unittest.mock.patch.object(checkpoint, "atomic_write", side_effect=PermissionError(13, "denied")):
            j.record(dict(csv_row=2, url="u", asset_id="1"))
        self.assertTrue(any("could not write the checkpoint" in x for x in self.logged))

    def test_header_is_written_once_and_answers_are_appended(self):
        urllib.request.urlopen = FakeQualys()
        cp = self.cp()
        cp.start()
        with open(cp.path, "rb") as f:
            header = f.read()
        writes = []
        real = checkpoint.atomic_write
        cp.install()
        try:
            with unittest.mock.patch.object(checkpoint, "atomic_write",
                                            side_effect=lambda p, d: (writes.append(p), real(p, d))):
                detections()
        finally:
            cp.uninstall()
        self.assertEqual(len(writes), 3)                          # one file per answer, the header is not rewritten
        self.assertNotIn(cp.path, writes)
        with open(cp.path, "rb") as f:
            self.assertEqual(f.read(), header)
        with open(cp.log_path, encoding="utf-8") as f:
            self.assertEqual(len(f.readlines()), 3)

    def test_line_cut_short_by_a_kill_is_ignored(self):
        cp, full = self.run_plan(FakeQualys())
        with open(cp.log_path, "a", encoding="utf-8") as f:
            f.write('{"add": "abc-0", "file": "abc-0.b')            # kill -9 in the middle of an append
        fake = FakeQualys()
        cp2, pages = self.run_plan(fake)
        self.assertTrue(cp2.resumed)
        self.assertEqual((pages, fake.calls), (full, ["https://gw.example/auth"]))


class LowFindings(CheckpointCase):
    """Finding 6: per-option names, INCOMPLETE with no MCP servers, stale temporary files."""

    def test_two_plans_in_one_folder_keep_their_own_checkpoint(self):
        a, b = self.cp(), self.cp(tags="Prod")
        self.assertNotEqual(a.path, b.path)
        self.assertEqual(os.path.dirname(a.path), os.path.dirname(b.path))
        self.run_plan(FakeQualys(), cp=a)
        self.run_plan(FakeQualys(), cp=b)
        for opts in ({}, dict(tags="Prod")):
            c = self.cp(**opts)
            c.start()
            self.assertTrue(c.resumed)

    def test_expired_checkpoints_of_other_options_are_swept(self):
        old = self.cp(tags="Old")
        old.now = lambda: time.time() - 30 * 86400
        old.start()
        self.assertTrue(os.path.exists(old.path))
        self.cp().start()
        self.assertFalse(os.path.exists(old.path))
        self.assertFalse(os.path.exists(old.dir))

    def test_stale_temporary_files_are_removed(self):
        stale = os.path.join(self.dir, ".tmp-abc.part")
        fresh = os.path.join(self.dir, ".tmp-def.part")
        for p in (stale, fresh):
            with open(p, "wb") as f:
                f.write(b"x")
        os.utime(stale, (time.time() - 3600, time.time() - 3600))
        self.cp().start()
        self.assertFalse(os.path.exists(stale))
        self.assertTrue(os.path.exists(fresh))                    # may belong to a run writing right now

    def test_no_mcp_servers_with_failed_batches_is_incomplete(self):
        a = types.SimpleNamespace(appliance=None, scanner_tag=None, no_csam=True, no_scanner_history=True,
                                  from_xml=["x"], save_xml=None, days=30, min_confidence="likely")
        cp = self.cp()
        cp.start()
        out = []
        with unittest.mock.patch.object(m2t, "mint_jwt", return_value="tok"), \
                unittest.mock.patch.object(m2t, "fetch", return_value=([], [])), \
                unittest.mock.patch.object(m2t, "build", return_value=([], [])), \
                unittest.mock.patch.object(m2t, "log"), \
                unittest.mock.patch.object(m2t, "err", side_effect=lambda *x: out.append(" ".join(x))):
            m2t.FAILED[:] = ["detections 2/2 (hosts 301-600): HTTP 500"]
            try:
                with self.assertRaises(SystemExit) as e:
                    m2t._plan(a, "s", USER, PASSWORD, ("p1", "https://api.example", "https://gw.example"), set(), cp)
            finally:
                m2t.FAILED.clear()
        self.assertIn("INCOMPLETE", str(e.exception.code))
        self.assertTrue(any("the plan is INCOMPLETE" in x for x in out))
        self.assertTrue(os.path.exists(cp.path))                  # kept for the next run

    def test_no_mcp_servers_without_failures_completes(self):
        a = types.SimpleNamespace(appliance=None, scanner_tag=None, no_csam=True, no_scanner_history=True,
                                  from_xml=["x"], save_xml=None, days=30, min_confidence="likely")
        cp = self.cp()
        cp.start()
        with unittest.mock.patch.object(m2t, "mint_jwt", return_value="tok"), \
                unittest.mock.patch.object(m2t, "fetch", return_value=([], [])), \
                unittest.mock.patch.object(m2t, "build", return_value=([], [])), \
                unittest.mock.patch.object(m2t, "log"):
            m2t.FAILED.clear()
            with self.assertRaises(SystemExit) as e:
                m2t._plan(a, "s", USER, PASSWORD, ("p1", "https://api.example", "https://gw.example"), set(), cp)
        self.assertIn("nothing to plan", str(e.exception.code))
        self.assertFalse(os.path.exists(cp.path))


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
        self.assertIn(".tmp-*.part", gi)


if __name__ == "__main__":
    unittest.main()

"""
checkpoint.py - checkpoint and resume for mcp-to-totalai.

plan  (PlanCheckpoint) saves the Qualys API answers it reads, as they arrive, in the output folder:
        <out>/.mcp-to-totalai-plan-<id>.checkpoint.json   header: tool version, options fingerprint, run start time
        <out>/.mcp-to-totalai-plan-<id>.checkpoint.d/     the saved answers (one file each) + answers.log, the list
                                                          of saved answers (one line appended per answer)
      <id> comes from the options, so two plans with different options in one folder do not share a checkpoint.
      A plan that stops part way (Ctrl+C, a closed terminal, a lost connection, a reboot) resumes on the next run
      with the same options: answers already saved are read from the folder instead of asked for again, so paging
      carries on from the first page not yet read (the next-page marker is inside the last saved page). The run's
      start time is kept too, so time-based filters (--days, scan-date windows) are the same as in the first run.
      An answer is saved only when it is a usable answer: HTTP 2xx, XML or JSON that parses, and not an error
      envelope. Answers read inside a batch() that fails are dropped again, so a failed batch is asked for live on
      the next run. Pages of a stateful cursor chain (TotalAI scrollInfo, the new detection API nextPageRef) are saved
      only once the whole chain has been read: a resumed run never continues a chain with an old cursor.
apply (ApplyJournal) records every asset it created and scan it launched, as soon as TotalAI answers:
        <csv name>.apply.checkpoint.json
      If apply is killed before it could write the CSV, the next apply puts those results into the CSV first and does
      not repeat them. The journal is tied to the gateway and the user only (its file name ties it to the CSV, so a
      moved out/ folder or another path to it does not matter): it never expires and is never
      dropped because of another tool version or other options (it records real changes in TotalAI).

plan checkpoint: a different tool version or other options -> ignored (and removed); older than MAX_AGE_DAYS after
the first run started -> ignored; --fresh removes it; unreadable -> a warning and a fresh start; deleted when the run
completes. A checkpoint that cannot be written is a warning, never the end of a run. Files are written atomically
(temporary file + os.replace, retried while Windows holds the file), so a kill mid-write leaves the previous version.

Never saved: credentials, login tokens, request headers, the gateway login request or its answer, and the scanner
appliance lists (they can hold appliance details such as activation codes). Options are kept as given on the command
line, except the user name, which is kept only as a one-way hash.
"""
import contextlib, glob, hashlib, io, json, os, tempfile, threading, time, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from email.message import Message

TOOL = "mcp-to-totalai"
FORMAT = 2
MAX_AGE_DAYS = 7
PLAN_NAME = ".mcp-to-totalai-plan"
LOG_NAME = "answers.log"
TMP_PREFIX, TMP_SUFFIX = ".tmp-", ".part"
TMP_STALE_SECONDS = 600                           # a temporary file this old is left over from a killed run
REPLACE_TRIES = 6                                 # os.replace retries while another program holds the file (Windows)
HLD_PATH = "/vmrs/api/1.0/host/list/detections"   # new host detection API: its GET requests follow nextPageRef
_quiet = lambda *a: None
ACTIVE = None                                     # the installed PlanCheckpoint (for batch())


def _replace(tmp, path, sleep=time.sleep):
    """os.replace, retried a few times on PermissionError: on Windows an antivirus scanner, the search indexer or
    Excel can hold the target for a moment."""
    for attempt in range(REPLACE_TRIES):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == REPLACE_TRIES - 1:
                raise
            sleep(0.05 * 2 ** attempt)


def atomic_write(path, data):
    """Write bytes to path through a temporary file in the same folder + os.replace (atomic on Windows and POSIX)."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=TMP_PREFIX, suffix=TMP_SUFFIX)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def remove_stale_temp(folder, now=time.time):
    """Remove temporary files (.tmp-*.part) that a killed run left in folder. Recent ones may belong to a run that is
    writing right now, so only files older than TMP_STALE_SECONDS are removed."""
    n = 0
    for p in glob.glob(os.path.join(glob.escape(folder), TMP_PREFIX + "*" + TMP_SUFFIX)):
        try:
            if now() - os.path.getmtime(p) > TMP_STALE_SECONDS:
                os.remove(p)
                n += 1
        except OSError:
            pass
    return n


def user_tag(user):
    """A one-way hash of the user name: a run as another user does not resume this user's checkpoint."""
    return "sha256:" + hashlib.sha256(f"{TOOL} user\n{user or ''}".encode("utf-8")).hexdigest()[:16]


def fingerprint(options):
    return hashlib.sha256(json.dumps(options, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _when(epoch):
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")


def _remove(path):
    try:
        if os.path.isdir(path):
            for name in os.listdir(path):
                try:
                    os.remove(os.path.join(path, name))
                except OSError:
                    pass
            os.rmdir(path)
        elif os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def _read_header(path, formats=(FORMAT,)):
    """-> the checkpoint header dict; raises ValueError (and friends) if it is not a checkpoint of this tool."""
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    if not isinstance(d, dict) or d.get("tool") != TOOL or d.get("format") not in formats:
        raise ValueError("not a checkpoint of this tool and format")
    float(d["written"]), float(d["run_started"]), str(d["fingerprint"]), str(d["version"])
    return d


class _Checkpoint:
    """Shared header / delete logic. options: what the run's result depends on (never credentials)."""

    def __init__(self, path, command, version, options, log=_quiet, warn=_quiet, now=time.time):
        self.path, self.command, self.version = path, command, version
        self.options = dict(options)
        self.fp = fingerprint(dict(self.options, command=command))
        self.log, self.warn, self.now = log, warn, now
        self.write_failures = 0

    def _files(self):
        return [self.path]

    def delete(self):
        for p in self._files():
            _remove(p)

    def _header(self, **more):
        return dict(tool=TOOL, format=FORMAT, version=self.version, command=self.command, fingerprint=self.fp,
                    options=self.options, written=self.now(), written_at=_when(self.now()), **more)

    def _write_failed(self, what, e):
        """A checkpoint write failed: warn (once) and carry on - the run itself does not need the checkpoint."""
        self.write_failures += 1
        if self.write_failures == 1:
            self.warn(f"WARNING: could not write the checkpoint ({what}: {type(e).__name__}: {str(e)[:160]}) - the "
                      f"run carries on; if it is interrupted, the next run may ask Qualys again for some answers")

    def _diff(self, d):
        old = d.get("options") if isinstance(d.get("options"), dict) else {}
        return sorted(k for k in set(old) | set(self.options) if old.get(k) != self.options.get(k))


class _Replay(io.BytesIO):
    """A saved answer, returned in place of urlopen()'s response (read(), status, context manager)."""

    def __init__(self, data, url, status=200):
        super().__init__(data)
        self.status = self.code = status
        self.url = url
        self.headers = self.msg = Message()

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def info(self):
        return self.headers


def _request_parts(req):
    if isinstance(req, str):
        return "GET", req, b""
    data = req.data if isinstance(getattr(req, "data", None), (bytes, bytearray)) else b""
    return req.get_method().upper(), req.full_url, bytes(data)


def cacheable(method, url):
    """Reads only: GET, or POST to a search / list endpoint. Never the gateway login (its body holds the password)
    and never a scanner appliance list (it can hold appliance details such as activation codes)."""
    path = urllib.parse.urlsplit(url).path.rstrip("/").lower()
    if path.endswith("/auth") or "appliance" in path:
        return False
    return method == "GET" or (method == "POST" and ("/search" in path or "/list/" in path))


def usable(status, data):
    """-> (True, parsed JSON or None) if the answer may be saved: HTTP 2xx, and XML / JSON that parses and is not an
    error envelope (VM API SIMPLE_RETURN with a CODE, JSON status error / errorCode / responseCode not SUCCESS).
    An empty answer is usable (CSAM sends one for no matches); other text is saved as it is."""
    if not 200 <= int(status or 200) < 300:
        return False, None
    head = data.lstrip()[:1]
    if head == b"<":
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            return False, None
        return not (root.tag == "SIMPLE_RETURN" or root.find("./RESPONSE/CODE") is not None), None
    if head in (b"{", b"["):
        try:
            d = json.loads(data)
        except ValueError:
            return False, None
        if isinstance(d, dict):
            st, rc = d.get("status"), d.get("responseCode")
            if isinstance(st, str) and st.lower() in ("error", "failed", "failure", "fail"):
                return False, d
            if d.get("errorCode") or (isinstance(rc, str) and rc.upper() != "SUCCESS"):
                return False, d
        return True, d
    return True, None


def _canon(v):
    return json.dumps(v, sort_keys=True, default=str)


class PlanCheckpoint(_Checkpoint):
    """Saved API answers of one plan run, replayed on resume. Thread-safe (scanner history reads in parallel)."""

    def __init__(self, folder, version, options, log=_quiet, warn=_quiet, now=time.time):
        self.folder = folder or "."
        fp = fingerprint(dict(options, command="plan"))
        self.name = f"{PLAN_NAME}-{fp[:12]}.checkpoint"
        super().__init__(os.path.join(self.folder, self.name + ".json"), "plan", version, options, log, warn, now)
        self.dir = os.path.join(self.folder, self.name + ".d")
        self.log_path = os.path.join(self.dir, LOG_NAME)
        self.responses, self.count = {}, {}
        self.pending = {}                         # stateful cursor -> answers of a chain not yet complete
        self.replayed = self.recorded = 0
        self.lock = threading.RLock()
        self.local = threading.local()            # per-thread stack of open batches
        self._inner = None
        self.run_started = None
        self.resumed = False
        self.disabled = False                     # the header could not be written: save nothing more

    def _files(self):
        return [self.path, self.dir]

    # ---------------------------------------------------------------- load / start
    def _load(self, fresh):
        """-> (header, saved answers) to resume from, or None (then this checkpoint's files are removed)."""
        if not any(os.path.exists(p) for p in self._files()):
            return None
        if fresh:
            self.log(f"--fresh: starting over, checkpoint {self.path} deleted")
            self.delete()
            return None
        try:
            d = _read_header(self.path)
            responses = self._read_log()
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
            self.warn(f"WARNING: checkpoint {self.path} is unreadable ({type(e).__name__}: {str(e)[:120]}) - "
                      "ignored, starting fresh")
            self.delete()
            return None
        why = None
        if d["version"] != self.version:
            why = f"it was written by version {d['version']}, this is {self.version}"
        elif d.get("command") != self.command or d["fingerprint"] != self.fp:
            diff = self._diff(d)
            why = "it is for other options" + (f" ({', '.join(diff)})" if diff else "")
        elif self.now() - float(d["run_started"]) > MAX_AGE_DAYS * 86400:
            # age counts from the FIRST run: resumed runs do not keep an old checkpoint (and its old data) alive
            why = f"its first run started more than {MAX_AGE_DAYS} days ago ({_when(float(d['run_started']))})"
        if why:
            self.log(f"checkpoint {self.path} ignored, starting fresh: {why}")
            self.delete()
            return None
        return d, responses

    def _read_log(self):
        """answers.log -> {name: entry}. Lines are applied in order ('add' then maybe 'drop'). A line cut short by a
        kill is skipped; an entry whose file is missing is skipped (that answer is asked for again)."""
        out = {}
        if not os.path.exists(self.log_path):
            return out
        with open(self.log_path, "rb") as f:
            for raw in f:
                try:
                    e = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(e, dict):
                    continue
                if "drop" in e:
                    out.pop(str(e["drop"]), None)
                elif "add" in e and isinstance(e.get("file"), str):
                    out[str(e["add"])] = e
        return {k: e for k, e in out.items() if os.path.isfile(os.path.join(self.dir, os.path.basename(e["file"])))}

    def _sweep(self):
        """Remove what killed runs left behind: temporary files, and other plans' checkpoints in this folder that
        expired (first run more than MAX_AGE_DAYS ago) or that no version can read."""
        for folder in (self.folder, self.dir):
            if os.path.isdir(folder):
                remove_stale_temp(folder, self.now)
        for p in glob.glob(os.path.join(glob.escape(self.folder), PLAN_NAME + "*.checkpoint.json")):
            if os.path.abspath(p) == os.path.abspath(self.path):
                continue
            try:
                started = float(_read_header(p)["run_started"])
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                try:
                    started = os.path.getmtime(p)
                except OSError:
                    continue
            if self.now() - started > MAX_AGE_DAYS * 86400:
                _remove(p)
                _remove(p[:-len(".json")] + ".d")

    def start(self, fresh=False):
        """Load or start the checkpoint -> the run's start time (epoch seconds) to use for time-based filters."""
        self._sweep()
        loaded = self._load(fresh)
        if loaded:
            d, self.responses = loaded
            self.run_started, self.resumed = float(d["run_started"]), True
            self.log(f"resuming from checkpoint of a plan started {_when(self.run_started)}, "
                     f"{len(self.responses)} pages done ({self.path}); --fresh to start over")
        else:
            self.delete()
            self.run_started = self.now()
            try:
                os.makedirs(self.dir, exist_ok=True)
                atomic_write(self.path, json.dumps(self._header(run_started=self.run_started,
                                                                run_started_at=_when(self.run_started)),
                                                   indent=1).encode("utf-8"))
            except OSError as e:
                self._write_failed("checkpoint header", e)
                self.disabled = True
        return self.run_started

    # ---------------------------------------------------------------- urlopen hook
    def install(self):
        """Route urllib.request.urlopen through the checkpoint (outside any logging wrapper already installed)."""
        global ACTIVE
        if self._inner is None:
            self._inner = urllib.request.urlopen
            urllib.request.urlopen = self.urlopen
            ACTIVE = self

    def uninstall(self):
        global ACTIVE
        if self._inner is not None:
            urllib.request.urlopen = self._inner
            self._inner = None
        if ACTIVE is self:
            ACTIVE = None

    def _cursor_in(self, method, url, body):
        """-> the stateful cursor this request continues, or None. A GET to the new detection API follows a
        nextPageRef (its first page is a POST); a JSON body with scrollInfo continues a TotalAI / CSAM scroll."""
        path = urllib.parse.urlsplit(url).path.rstrip("/")
        if ("url", url) in self.pending or (method == "GET" and path.endswith(HLD_PATH)):
            return ("url", url)
        if body[:1] == b"{" and b'"scrollInfo"' in body:
            try:
                s = json.loads(body).get("scrollInfo")
            except (ValueError, AttributeError):
                return None
            if s:
                return ("scroll", path, _canon(s))
        return None

    def _cursor_out(self, url, d, chain):
        """-> the cursor that continues this answer's chain, or None when the chain is complete."""
        if not isinstance(d, dict):
            return None
        nxt = d.get("nextPageRef")
        if nxt:
            return ("url", urllib.parse.urljoin(url, str(nxt)))
        s = d.get("scrollInfo")
        if not s:
            return None
        if not d.get("content"):                  # an empty page ends a scroll
            return None
        # not complete at totalElements: some callers ask once more and stop only on the empty page. A caller that
        # stops earlier leaves the chain unsaved (dropped when the next chain on that endpoint starts).
        return ("scroll", urllib.parse.urlsplit(url).path.rstrip("/"), _canon(s))

    def urlopen(self, req, *args, **kw):
        inner = self._inner or urllib.request.urlopen
        method, url, body = _request_parts(req)
        if not cacheable(method, url):
            return inner(req, *args, **kw)
        key = hashlib.sha256(b"\n".join((method.encode(), url.encode("utf-8"), body))).hexdigest()[:40]
        with self.lock:                           # the n-th identical request of the run replays the n-th answer
            n = self.count.get(key, 0)
            entry = self.responses.get(f"{key}-{n}")
            if entry is not None:
                try:
                    with open(os.path.join(self.dir, os.path.basename(entry["file"])), "rb") as f:
                        data = f.read()
                except OSError:
                    entry = None                  # file gone: ask Qualys again
                else:
                    self.count[key] = n + 1
                    self.replayed += 1
            cursor = None if entry is not None else self._cursor_in(method, url, body)
        if entry is not None:
            return _Replay(data, url)
        r = inner(req, *args, **kw)
        try:
            data = r.read()
            status = getattr(r, "status", 200) or 200
        finally:
            try:
                r.close()
            except Exception:
                pass
        with self.lock:
            n = self.count.get(key, 0)
            self.count[key] = n + 1
            ok, d = usable(status, data)
            if not ok or self.disabled:
                return _Replay(data, url, status)  # not saved: the caller sees it, a resumed run asks again
            if cursor is not None and cursor not in self.pending:
                return _Replay(data, url, status)  # continues a chain this run did not read live: never saved
            if cursor is None:                    # a new request on this endpoint: chains left unfinished are dropped
                path = urllib.parse.urlsplit(url).path.rstrip("/")
                for k in [k for k, c in self.pending.items() if c["path"] == path]:
                    del self.pending[k]
                chain = {"answers": [], "path": path}
            else:
                chain = self.pending.pop(cursor)
            chain["answers"].append((f"{key}-{n}", data, method, url))
            nxt = self._cursor_out(url, d, chain)
            if nxt is not None:
                self.pending[nxt] = chain         # saved once the chain is complete
            else:
                self._commit(chain["answers"])
        return _Replay(data, url, status)

    def _commit(self, answers):
        """Save answers: each file first, then one line in answers.log (append; a kill leaves at most a cut line)."""
        lines, names = [], []
        for name, data, method, url in answers:
            try:
                atomic_write(os.path.join(self.dir, name + ".bin"), data)
            except OSError as e:
                self._write_failed("saved answer", e)
                return
            e = dict(add=name, file=name + ".bin", method=method, path=urllib.parse.urlsplit(url).path,
                     bytes=len(data), saved=_when(self.now()))
            lines.append(json.dumps(e) + "\n")
            names.append((name, e))
        try:
            self._append("".join(lines))
        except OSError as e:
            self._write_failed("answers.log", e)
            return
        for name, e in names:
            self.responses[name] = e
            for b in getattr(self.local, "batches", []):
                b.add(name)
        self.recorded += len(names)

    def _append(self, text):
        """Append lines to answers.log. A line cut short by a kill is ended first, so it cannot swallow the next."""
        with open(self.log_path, "a+b") as f:
            f.seek(0, os.SEEK_END)
            if f.tell():
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    text = "\n" + text
            f.seek(0, os.SEEK_END)
            f.write(text.encode("utf-8"))

    def _drop(self, names):
        names = [n for n in names if n in self.responses]
        if not names:
            return
        try:
            self._append("".join(json.dumps({"drop": n}) + "\n" for n in names))
        except OSError as e:
            self._write_failed("answers.log", e)
        for n in names:
            e = self.responses.pop(n)
            _remove(os.path.join(self.dir, os.path.basename(e["file"])))
        self.recorded -= len(names)

    @contextlib.contextmanager
    def batch(self):
        """Answers saved inside the block are dropped again if the block fails with an error (an error envelope, a
        parse error, a VM API error the caller then records as FAILED): the next run asks for that batch live. An
        interruption (Ctrl+C, exit) keeps them: each saved answer was already checked, so the next run resumes page
        by page."""
        stack = self.local.__dict__.setdefault("batches", [])
        mine = set()
        stack.append(mine)
        try:
            yield
        except Exception:
            with self.lock:
                self._drop(sorted(mine))
            raise
        finally:
            stack.pop()

    # ---------------------------------------------------------------- end of run
    def complete(self):
        self.pending.clear()
        self.uninstall()
        self.delete()
        self.log(f"checkpoint deleted (run complete; {self.replayed} answer(s) reused, {self.recorded} read now)")

    def keep(self, why):
        self.pending.clear()
        self.uninstall()
        self.log(f"checkpoint kept: {why} ({self.path})")


def batch():
    """PlanCheckpoint.batch() of the installed checkpoint, or nothing when no plan checkpoint is active."""
    cp = ACTIVE
    return cp.batch() if cp is not None else contextlib.nullcontext()


class JournalConflict(SystemExit):
    """An apply journal for this CSV was written by another user or for another gateway."""


class ApplyJournal(_Checkpoint):
    """Changes apply made in TotalAI (asset created, scan launched), recorded one by one as they happen.
    options: the gateway and the user (hash) - nothing else decides whether the journal applies."""

    FIELDS = ("csv_row", "url", "action", "asset_id", "scan_id", "scan_status", "scan_date", "error",
              "totalai_scanner")

    def __init__(self, path, version, options, log=_quiet, warn=_quiet, now=time.time):
        super().__init__(path, "apply", version, options, log, warn, now)
        self.entries = []
        self.run_started = None

    def start(self, fresh=False):
        """-> completed changes recorded by an interrupted apply on this CSV ([] if none). Never expires and is never
        dropped for another version or other apply options; written by another user or for another gateway -> stop
        (JournalConflict) unless fresh."""
        remove_stale_temp(os.path.dirname(os.path.abspath(self.path)), self.now)
        self.run_started = self.now()
        if not os.path.exists(self.path):
            return []
        if fresh:
            self.log(f"--fresh: checkpoint {self.path} deleted - changes it recorded are not merged into the CSV")
            self.delete()
            return []
        try:
            d = _read_header(self.path, formats=(1, FORMAT))    # the apply record did not change in format 2
            if not isinstance(d.get("done"), list) or not all(isinstance(e, dict) for e in d["done"]):
                raise ValueError("no list of completed changes")
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
            aside = self.path + ".unreadable"
            try:
                _replace(self.path, aside)
            except OSError:
                aside = self.path
            self.warn(f"WARNING: checkpoint {self.path} is unreadable ({type(e).__name__}: {str(e)[:120]}) - kept as "
                      f"{aside}; check TotalAI for assets / scans the interrupted apply may have made")
            return []
        done = [e for e in d["done"] if e.get("asset_id") or e.get("scan_id")]
        old = d.get("options") if isinstance(d.get("options"), dict) else {}
        diff = [k for k in ("gateway", "user") if old.get(k) != self.options.get(k)]  # other saved keys do not count
        if d.get("command") != self.command or diff:
            raise JournalConflict(
                f"checkpoint {self.path} holds {len(done)} change(s) an interrupted apply made in TotalAI, but it "
                f"was written for another {' / '.join(diff) or 'gateway or user'}. Run apply on that CSV as "
                f"that user to record them in the CSV, or add --fresh to discard the record.")
        self.entries = [{k: e.get(k, "") for k in self.FIELDS} for e in d["done"]]
        self.log(f"resuming from checkpoint written {_when(float(d['written']))}, {len(done)} completed change(s) "
                 f"recorded ({self.path}) - they are not repeated")
        return done

    def record(self, entry):
        self.entries.append({k: ("" if entry.get(k) is None else entry.get(k)) for k in self.FIELDS})
        try:
            atomic_write(self.path, json.dumps(self._header(run_started=self.run_started, done=self.entries),
                                               indent=1).encode("utf-8"))
        except OSError as e:
            self._write_failed("apply record", e)

    def clear(self):
        """The CSV now records everything: drop the journal."""
        self.entries = []
        self.delete()

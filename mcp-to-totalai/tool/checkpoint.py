"""
checkpoint.py - checkpoint and resume for mcp-to-totalai.

plan  (PlanCheckpoint) saves every Qualys API answer it reads, as it arrives, in the output folder:
        <out>/.mcp-to-totalai-plan.checkpoint.json   index: tool version, options fingerprint, run start time,
                                                     one entry per saved answer
        <out>/.mcp-to-totalai-plan.checkpoint.d/     the saved answers (one file each)
      A plan that stops part way (Ctrl+C, a closed terminal, a lost connection, a reboot) resumes on the next run
      with the same options: answers already saved are read from the folder instead of asked for again, so paging
      carries on from the first page not yet read (the next-page marker is inside the last saved page). The run's
      start time is kept too, so time-based filters (--days, scan-date windows) are the same as in the first run.
apply (ApplyJournal) records every asset it created and scan it launched, as soon as TotalAI answers:
        <csv name>.apply.checkpoint.json
      If apply is killed before it could write the CSV, the next apply puts those results into the CSV first and does
      not repeat them.

Both: a different tool version or different options -> the old checkpoint is ignored (and removed); --fresh removes
it; an unreadable checkpoint -> a warning and a fresh start; a checkpoint older than MAX_AGE_DAYS is not used. On a
successful run the checkpoint is deleted. Files are written atomically (temporary file + os.replace), so a kill
mid-write leaves the previous version.

Never saved: credentials, login tokens, request headers, and the gateway login request or its answer. Options are kept
as given on the command line, except the user name, which is kept only as a one-way hash.
"""
import hashlib, io, json, os, tempfile, threading, time, urllib.parse, urllib.request
from datetime import datetime
from email.message import Message

TOOL = "mcp-to-totalai"
FORMAT = 1
MAX_AGE_DAYS = 7
PLAN_NAME = ".mcp-to-totalai-plan.checkpoint"
_quiet = lambda *a: None


def atomic_write(path, data):
    """Write bytes to path through a temporary file in the same folder + os.replace (atomic on Windows and POSIX)."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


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


class _Checkpoint:
    """Shared load / validate / delete logic. options: what the run's result depends on (never credentials)."""

    def __init__(self, path, command, version, options, log=_quiet, warn=_quiet, now=time.time):
        self.path, self.command, self.version = path, command, version
        self.options = dict(options)
        self.fp = fingerprint(dict(self.options, command=command))
        self.log, self.warn, self.now = log, warn, now
        self.data = None

    def _files(self):
        return [self.path]

    def delete(self):
        for p in self._files():
            _remove(p)

    def _load(self, fresh):
        """-> the saved checkpoint dict to resume from, or None (then any old checkpoint files are removed)."""
        if not any(os.path.exists(p) for p in self._files()):
            return None
        if fresh:
            self.log(f"--fresh: starting over, checkpoint {self.path} deleted")
            self.delete()
            return None
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            if not isinstance(d, dict) or d.get("tool") != TOOL or d.get("format") != FORMAT:
                raise ValueError("not a checkpoint of this tool")
            float(d["written"]), float(d["run_started"]), str(d["fingerprint"]), str(d["version"])
            self._check(d)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
            self.warn(f"WARNING: checkpoint {self.path} is unreadable ({type(e).__name__}: {str(e)[:120]}) - "
                      "ignored, starting fresh")
            self.delete()
            return None
        why = None
        if d["version"] != self.version:
            why = f"it was written by version {d['version']}, this is {self.version}"
        elif d.get("command") != self.command or d["fingerprint"] != self.fp:
            old = d.get("options") if isinstance(d.get("options"), dict) else {}
            diff = sorted(k for k in set(old) | set(self.options) if old.get(k) != self.options.get(k))
            why = "it is for other options" + (f" ({', '.join(diff)})" if diff else "")
        elif self.now() - float(d["written"]) > MAX_AGE_DAYS * 86400:
            why = f"it is older than {MAX_AGE_DAYS} days (written {_when(float(d['written']))})"
        if why:
            self.log(f"checkpoint {self.path} ignored, starting fresh: {why}")
            self.delete()
            return None
        return d

    def _check(self, d):
        """Subclass: raise ValueError if the checkpoint's own data is not usable."""

    def _header(self, **more):
        return dict(tool=TOOL, format=FORMAT, version=self.version, command=self.command, fingerprint=self.fp,
                    options=self.options, written=self.now(), written_at=_when(self.now()), **more)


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
    """Reads only: GET, or POST to a search / list endpoint. Never the gateway login (its body holds the password)."""
    path = urllib.parse.urlsplit(url).path.rstrip("/").lower()
    if path.endswith("/auth"):
        return False
    return method == "GET" or (method == "POST" and ("/search" in path or "/list/" in path))


class PlanCheckpoint(_Checkpoint):
    """Saved API answers of one plan run, replayed on resume. Thread-safe (scanner history reads in parallel)."""

    def __init__(self, folder, version, options, log=_quiet, warn=_quiet, now=time.time):
        super().__init__(os.path.join(folder, PLAN_NAME + ".json"), "plan", version, options, log, warn, now)
        self.dir = os.path.join(folder, PLAN_NAME + ".d")
        self.responses, self.count = {}, {}
        self.replayed = self.recorded = 0
        self.lock = threading.Lock()
        self._inner = None
        self.run_started = None
        self.resumed = False

    def _files(self):
        return [self.path, self.dir]

    def _check(self, d):
        if not isinstance(d.get("responses"), dict):
            raise ValueError("no saved answers list")
        for k, e in d["responses"].items():
            if not os.path.isfile(os.path.join(self.dir, os.path.basename(str(e.get("file"))))):
                raise ValueError(f"saved answer {e.get('file')} is missing")

    def start(self, fresh=False):
        """Load or start the checkpoint -> the run's start time (epoch seconds) to use for time-based filters."""
        d = self._load(fresh)
        if d:
            self.responses, self.run_started, self.resumed = dict(d["responses"]), float(d["run_started"]), True
            self.log(f"resuming from checkpoint written {_when(float(d['written']))}, {len(self.responses)} pages "
                     f"done ({self.path}); --fresh to start over")
        else:
            self.delete()
            self.run_started = self.now()
        self._save()
        return self.run_started

    def _save(self):
        atomic_write(self.path, json.dumps(self._header(run_started=self.run_started, pages=len(self.responses),
                                                        responses=self.responses), indent=1).encode("utf-8"))

    def install(self):
        """Route urllib.request.urlopen through the checkpoint (outside any logging wrapper already installed)."""
        if self._inner is None:
            self._inner = urllib.request.urlopen
            urllib.request.urlopen = self.urlopen

    def uninstall(self):
        if self._inner is not None:
            urllib.request.urlopen = self._inner
            self._inner = None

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
            name = f"{key}-{n}"
            atomic_write(os.path.join(self.dir, name + ".bin"), data)
            self.responses[name] = dict(file=name + ".bin", method=method, path=urllib.parse.urlsplit(url).path,
                                        bytes=len(data), saved=_when(self.now()))
            self.recorded += 1
            self._save()
        return _Replay(data, url, status)

    def complete(self):
        self.uninstall()
        self.delete()
        self.log(f"checkpoint deleted (run complete; {self.replayed} answer(s) reused, {self.recorded} read now)")

    def keep(self, why):
        self.uninstall()
        self.log(f"checkpoint kept: {why} ({self.path})")


class ApplyJournal(_Checkpoint):
    """Changes apply made in TotalAI (asset created, scan launched), recorded one by one as they happen."""

    FIELDS = ("csv_row", "url", "action", "asset_id", "scan_id", "scan_status", "scan_date", "error",
              "totalai_scanner")

    def __init__(self, path, version, options, log=_quiet, warn=_quiet, now=time.time):
        super().__init__(path, "apply", version, options, log, warn, now)
        self.entries = []
        self.run_started = None

    def _check(self, d):
        if not isinstance(d.get("done"), list) or not all(isinstance(e, dict) for e in d["done"]):
            raise ValueError("no list of completed changes")

    def start(self, fresh=False):
        """-> completed changes recorded by an interrupted apply with the same options ([] if none)."""
        d = self._load(fresh)
        self.run_started = self.now()
        if not d:
            self.delete()
            return []
        done = [e for e in d["done"] if e.get("asset_id") or e.get("scan_id")]
        self.log(f"resuming from checkpoint written {_when(float(d['written']))}, {len(done)} completed change(s) "
                 f"recorded ({self.path}) - they are not repeated")
        return done

    def record(self, entry):
        self.entries.append({k: ("" if entry.get(k) is None else entry.get(k)) for k in self.FIELDS})
        atomic_write(self.path, json.dumps(self._header(run_started=self.run_started, done=self.entries),
                                           indent=1).encode("utf-8"))

    def clear(self):
        """The CSV now records everything: drop the journal."""
        self.entries = []
        self.delete()

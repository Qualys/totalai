"""VM host detection API: paging, timeouts and the run's scope filters, shared by every detection collector.

Measured on a test subscription: a detection call takes 60-80 s whatever it returns (5 hosts or 400), because Qualys reads
the subscription before it answers, and every further page costs about as much again (200-host pages instead of 1000
made a run 4 minutes slower). So pages stay large and are cut down only when one times out; filters (--tags, the
window) make pages smaller and runs narrower, but not single calls faster.
"""
from __future__ import annotations

import urllib.parse
import xml.etree.ElementTree as ET

from qualys import API_TIMEOUT, QualysError, QualysTimeout

DETECTION = "/api/6.0/fo/asset/host/vm/detection/"
MIN_PAGE = 10  # smallest truncation_limit a timed-out page is cut down to

# The run's scope, set once by collect.collect() before the sources run (read-only afterwards, also from worker threads)
TAGS: list[str] = []  # Qualys asset tag names: only assets with any of them
DAYS = 0  # only detections Qualys tested in the last DAYS days (0 = all); the export window drops older ones anyway


def set_scope(tags: list[str] | None = None, days: int = 0) -> None:
    global TAGS, DAYS
    TAGS = [t.strip() for t in (tags or []) if t and t.strip()]
    DAYS = max(0, int(days or 0))


def vm_filters(days: bool = True) -> dict:
    """Detection API filters for the scope. days=False for sources the export window does not apply to (vulns)."""
    f: dict = {}
    if TAGS:
        f.update(use_tags="1", tag_set_by="name", tag_include_selector="any", tag_set_include=",".join(TAGS))
    if days and DAYS:
        f["detection_last_tested_since_days"] = str(DAYS)
    return f


def csam_filters() -> list:
    """CSAM asset search filters for the scope (tags only; the window is applied to lastSeen after the export)."""
    return [{"field": "tags.name", "operator": "IN", "value": ",".join(TAGS)}] if TAGS else []


def vm_pages(q, params: dict, progress=None, what: str = "VM detection API"):
    """Yield the parsed XML root of each page, following WARNING/URL. A page that times out is asked for again with half
    its truncation_limit (down to MIN_PAGE) instead of the same request; then up to 2 plain retries. API errors raise."""
    params, timeouts = dict(params), 0
    while True:
        try:
            xml = q.api_call(DETECTION, params, retry_timeouts=False)
        except QualysTimeout:
            lim = int(params.get("truncation_limit") or 0)
            if lim > MIN_PAGE:
                params["truncation_limit"] = str(max(MIN_PAGE, lim // 2))
                if progress:
                    progress(f"no answer in {API_TIMEOUT}s, asking for {params['truncation_limit']} hosts per page")
                continue
            timeouts += 1
            if timeouts <= 2:
                if progress:
                    progress(f"no answer in {API_TIMEOUT}s, retrying (set QUALYS_API_TIMEOUT for longer)")
                continue
            raise QualysError(f"{what}: no answer in {API_TIMEOUT}s after 3 tries - set QUALYS_API_TIMEOUT higher, "
                              f"or narrow the run with --tags") from None
        root = ET.fromstring(xml)
        del xml  # the parsed tree is all that is kept
        if root.tag == "SIMPLE_RETURN":
            text = root.findtext("RESPONSE/TEXT") or ""
            if "no host" in text.lower():  # nothing in scope: an empty result, not an error
                return
            raise QualysError(f"{what}: {text}")
        yield root
        w = root.find(".//WARNING/URL")
        if w is None or not w.text:
            return
        # the next page keeps the (possibly reduced) page size
        lim = params.get("truncation_limit")
        params = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlparse(w.text.strip()).query).items()}
        if lim:
            params["truncation_limit"] = lim

"""Detection rules for QID 48288 RESULTS and process evidence (offline, stdlib unittest).

The cases come from an MCP detection review: a local test bench, real-world QID 48288 result shapes and field reports.
Run: python3 -m unittest discover -s tests -v   (from the mcp-to-totalai folder)
"""
import os, sys, unittest, unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tool"))
import mcp_evidence as mev       # noqa: E402
import mcp_scan_prep as prep     # noqa: E402


def results(resp, method="POST", path="/mcp", label="Model Context Protocol (MCP) Server detected on 8000 port.",
            extra_hdr="Accept: application/json, text/event-stream"):
    """A 48288 RESULTS block as Qualys prints it: label, our request, blank lines, the server reply."""
    req = f"{method} {path} HTTP/1.1\nHost: 10.0.0.5:8000\nUser-Agent: Mozilla/5.0\n{extra_hdr}\nConnection: close\n"
    return f"{label}\n{req}\n\n\n{resp}"


def verdict(resp, **kw):
    return prep.classify_probe(results(resp, **kw), "10.0.0.5", "8000", False)["verdict"]


class NetworkPositives(unittest.TestCase):
    def test_initialize_result(self):
        r = ('HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":'
             '"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"AI Test Server","version":"1.0"}}}')
        self.assertEqual(verdict(r), "definitive")

    def test_sse_endpoint_event(self):
        self.assertEqual(verdict("event: endpoint\ndata: /messages/?session_id=ab12cd\n\n", method="GET", path="/sse"),
                         "definitive")

    def test_sdk_406_literal(self):
        r = ('HTTP/1.1 406 Not Acceptable\n\n{"jsonrpc":"2.0","error":{"code":-32000,"message":"Not Acceptable: Client '
             'must accept both application/json and text/event-stream"},"id":null}')
        self.assertEqual(verdict(r), "definitive")

    def test_ts_sdk_no_session(self):
        r = ('HTTP/1.1 400 Bad Request\n\n{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: No valid '
             'session ID provided"},"id":null}')
        self.assertEqual(verdict(r), "definitive")

    def test_2026_version_error(self):
        r = ('HTTP/1.1 400 Bad Request\n\n{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"Unsupported '
             'protocol version","data":{"supported":["2026-07-28","2025-11-25"]}}}')
        self.assertEqual(verdict(r), "definitive")

    def test_2026_discover_result(self):
        r = ('HTTP/1.1 200 OK\n\n{"jsonrpc":"2.0","id":1,"result":{"resultType":"server/discover","supportedVersions":'
             '["2026-07-28"],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"deepwiki","version":"1"}}}}')
        self.assertEqual(verdict(r), "definitive")

    def test_session_header(self):
        r = 'HTTP/1.1 200 OK\nMcp-Session-Id: 4d8d126d-aaaa\nContent-Type: text/event-stream\n\nevent: message\n'
        self.assertEqual(verdict(r), "definitive")

    def test_oauth_metadata_naming_mcp(self):
        r = ('HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer resource_metadata="https://x.example/.well-known/'
             'oauth-protected-resource/mcp"\n\n')
        self.assertEqual(verdict(r), "auth_required")

    def test_basic_realm_naming_mcp(self):            # nginx in front of an MCP server (lab :8000)
        r = 'HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm="qualys-mcp"\n\n<html>401</html>'
        self.assertEqual(verdict(r, method="GET", path="/"), "auth_required")

    def test_token_error_text(self):                  # token-error text from an MCP gateway
        r = ('HTTP/1.1 401 Unauthorized\n\n{"error":"invalid_token","error_description":"Token expired - clear '
             'authentication tokens in your MCP client and reconnect"}')
        self.assertEqual(verdict(r, method="GET", path="/"), "auth_required")


class NetworkNegatives(unittest.TestCase):
    def test_sse_data_without_endpoint_event(self):  # look-alike event streams
        self.assertEqual(verdict("data: /messages/918e9b66-ca3b\n\n", method="GET", path="/sse"), "likely_network")

    def test_lsp_style_capabilities_only(self):      # 'capabilities' alone is not MCP (LSP initialize looks like it)
        r = 'HTTP/1.1 200 OK\n\n{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"hoverProvider":true}}}'
        self.assertNotEqual(verdict(r), "definitive")

    def test_generic_jsonrpc_error(self):            # Ethereum / generic JSON-RPC answering rpc.discover
        r = ('HTTP/1.1 200 OK\n\n{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"the method rpc.discover '
             'does not exist/is not available"}}')
        self.assertEqual(verdict(r), "weak")

    def test_generic_bearer_challenge(self):         # any protected REST API (48288 D14)
        r = 'HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer realm="api"\n\n{"error":"Authentication required"}'
        self.assertEqual(verdict(r, method="GET", path="/api"), "weak")

    def test_rfc9728_without_mcp(self):              # OAuth-protected non-MCP API
        r = ('HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer resource_metadata="https://api.example/.well-known/'
             'oauth-protected-resource"\n\n')
        self.assertEqual(verdict(r, method="GET", path="/v1/orders"), "weak")

    def test_iis_header_echo(self):                  # IIS header dump
        r = 'HTTP/1.1 200 OK\n\n<pre>HTTP_MCP_PROTOCOL_VERSION:2025-06-18\nHTTP_HOST:10.0.0.5</pre>'
        self.assertEqual(verdict(r, method="GET", path="/"), "false_positive_echo")

    def test_json_echo(self):                        # echo servers
        r = 'HTTP/1.1 200 OK\n\n{"headers":{"mcp-protocol-version":"2025-06-18","qualys-scan":"VM"}}'
        self.assertEqual(verdict(r, method="GET", path="/"), "false_positive_echo")

    def test_reflected_path_404(self):               # error page repeats the path
        r = 'HTTP/1.1 404 Not Found\n\n<pre>Cannot GET /mcp-server/mcp</pre>'
        self.assertEqual(verdict(r, method="GET", path="/mcp-server/mcp"), "false_positive_echo")

    def test_session_id_text_in_body_only(self):     # the header name inside a page is not a header
        r = 'HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>\nMcp-Session-Id: see docs</p>'
        self.assertNotEqual(verdict(r, method="GET", path="/"), "definitive")

    def test_html_page(self):
        self.assertEqual(verdict('HTTP/1.1 200 OK\n\n<!DOCTYPE html><title>Sign In</title>', method="GET",
                                 path="/v1/metadata"), "weak")


class Processes(unittest.TestCase):
    def test_env_values_do_not_match(self):          # -mcp inside an environment value
        line = ("root 1 0.0 0.1 1 1 ? Ssl 10:00 0:01 /usr/bin/java -jar billing.jar --port 8443 "
                "SECRET_ARN=arn:aws:secretsmanager:us-east-1:1:secret:prod-mcp-abc PATH=/usr/bin")
        self.assertEqual(mev.parse_processes(line), {})

    def test_gitlab_runner(self):                    # CI runner, not an MCP server
        self.assertFalse(mev.is_mcp_command(mev.command_only(
            "/usr/bin/gitlab-runner run --working-directory /home/gitlab-runner --listen-address :9252 mcp_server")))

    def test_log_tee(self):
        self.assertFalse(mev.is_mcp_command("tee -a /var/log/vulnerable-mcp.log"))
        self.assertFalse(mev.is_mcp_command("python app.py --config /etc/app/mcp.json --port 8080"))

    def test_real_servers_still_match(self):
        for c in ("/usr/local/bin/uvicorn ecs_mcp_server:app --host 0.0.0.0 --port 8003",
                  "npm exec supergateway --stdio uvx mcp-server-fetch --port 3000",
                  "npx -y @modelcontextprotocol/server-everything streamableHttp",
                  "/app/mcp-grafana -t sse --port 8000", "python -m fastmcp run server.py"):
            self.assertTrue(mev.is_mcp_command(mev.command_only(c)), c)

    def test_port_from_env(self):
        out = mev.parse_processes("node /srv/my-mcp/dist/index.js MCP_PORT=7010 HOME=/root")
        self.assertIn("7010", out)

    def test_secrets_redacted(self):
        out = mev.parse_processes("python mcp_server.py --port 8000 --api-key sk-abcdef1234567890XYZ "
                                  "--db postgres://svc:hunter2@db/x GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUV")
        cmd = out["8000"]["cmd"]
        for s in ("sk-abcdef", "hunter2", "ghp_ABC"):
            self.assertNotIn(s, cmd)

    def test_agent_results_redacted(self):
        fake = "not" + "-a-real-" + "value"                     # built at runtime: no key-shaped literal in the repo
        r = ("root 5 0.0 1.5 1 1 ? Ssl May28 0:00 npx mcp-server-x --port 3000 --token abcdefghijklmnop "
             "AWS_SECRET_ACCESS_KEY=" + fake)
        ev = prep.classify_agent(r, "10.0.0.5")[0]["evidence"]
        self.assertNotIn("abcdefghijklmnop", ev)
        self.assertNotIn(fake, ev)


PS = "root 5 0.0 1.5 1100 6200 ? Ssl May28 0:00 "


class ReviewFindings(unittest.TestCase):
    """Cases from the 1.3.0 code review: each failed on the first 1.3.0 draft."""

    def test_agent_keeps_qualys_flagged_servers(self):           # finding 1
        for cmd, port in (("npx -y @playwright/mcp@latest --port 8931", "8931"),
                          ("node /opt/mcp/index.js --port 8000", "8000"),
                          ("python3 server.py --transport streamable-http --port 8000", "8000")):
            rows = prep.classify_agent(PS + cmd, "10.0.0.5")
            self.assertEqual((rows[0]["verdict"], rows[0]["port"]), ("likely_agent", port), cmd)

    def test_agent_drops_env_only_and_runner(self):
        self.assertEqual(prep.classify_agent(PS + "java -jar billing.jar --port 8443 ARN=prod-mcp-x", "h")[0]["verdict"],
                         "agent_no_port")
        self.assertEqual(prep.classify_agent(PS + "/usr/bin/gitlab-runner run --port 9252 mcp_server", "h")[0]["verdict"],
                         "agent_no_port")

    def test_redaction_keeps_names_and_ports(self):              # finding 2
        self.assertEqual(mev.redact("node /srv/mcp-server-auth --port 8000"), "node /srv/mcp-server-auth --port 8000")
        self.assertEqual(mev.redact("uvicorn auth_mcp:app --port 8001"), "uvicorn auth_mcp:app --port 8001")
        self.assertEqual(mev.redact("app --auth --port 8000"), "app --auth --port 8000")    # flag without value
        rows = prep.classify_agent(PS + "node /srv/mcp-server-auth --port 8000", "h")
        self.assertEqual(rows[0]["port"], "8000")
        self.assertIn("8000", mev.parse_processes("uvicorn auth_mcp:app --port 8000 --token abcdefgh"))

    def test_redaction_catches_more_shapes(self):                # finding 3
        for line, secret in (('--password="s3cr3t pw"', "s3cr3t"), ("--api_key='x y z'", "x y z"),
                             ("--client-secret: abc12345", "abc12345"), ("pass=hunter2", "hunter2"),
                             ('--config {"apiKey":"abcd1234"}', "abcd1234"), ("MY_TOKEN=tok123456", "tok123456"),
                             ("--header Authorization: Bearer abcdefghijk", "abcdefghijk")):
            self.assertNotIn(secret, mev.redact("mcp-server-x " + line), line)

    def test_bearer_at_mcp_path_is_not_mcp(self):               # finding 4
        r = 'HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer realm="api"\n\n{"error":"Authentication required"}'
        self.assertEqual(verdict(r, method="GET", path="/mcp"), "weak")

    def test_rfc9728_on_mcp_path(self):                          # metadata at the origin root, probe on /mcp
        r = ('HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer resource_metadata="https://h.example/.well-known/'
             'oauth-protected-resource"\n\n')
        self.assertEqual(verdict(r, method="GET", path="/mcp"), "auth_required")

    def test_more_sdk_literals(self):                            # finding 5
        self.assertEqual(verdict('HTTP/1.1 406 Not Acceptable\n\n{"jsonrpc":"2.0","error":{"code":-32000,"message":'
                                 '"Not Acceptable: Client must accept text/event-stream"},"id":null}', method="GET"),
                         "definitive")
        self.assertEqual(verdict('HTTP/1.1 415 Unsupported Media Type\n\n{"jsonrpc":"2.0","error":{"code":-32000,'
                                 '"message":"Unsupported Media Type: Content-Type must be application/json"},"id":null}'),
                         "definitive")
        self.assertEqual(verdict('HTTP/1.1 405 Method Not Allowed\n\n{"jsonrpc":"2.0","error":{"code":-32000,'
                                 '"message":"Method not allowed."},"id":null}', method="GET"), "likely_network")

    def test_runner_in_tsv_process_table(self):                  # finding 6 (real 45565 layout)
        hdr = "User\tPID\tCPU\tMEM\tVSZ\tRSS\tTTY\tSTAT\tETIME\tSTART\tTIME\tCOMMAND\tRealPath\tPackageName\tVersion\tArguments\t"
        runner = "gitlab-+\t900\t0.1\t0.2\t1\t1\t?\tSsl\t10:00\tWed\t0:01\t/usr/bin/gitlab-runner\t/usr/bin/gitlab-runner\t \t \trun --listen-address :9252 --port 9252 mcp_server\t"
        ecs = "root\t7\t0\t0\t1\t1\t?\tSsl\t1\tWed\t0:01\t/usr/local/bin/python3.10\t/usr/local/bin/python3.10\t \t \t/usr/local/bin/uvicorn ecs_mcp_server:app --host 0.0.0.0 --port 8003\t"
        out = mev.parse_processes("\n".join((hdr, runner, ecs)))
        self.assertEqual(sorted(out), ["8003"])
        self.assertIn("ecs_mcp_server:app", out["8003"]["cmd"])

    def test_windows_process_table(self):                        # real 45517 layout
        hdr = "Name\tCommandLine\tCaption\tCreationDate\tDescription\tExecutablePath\tExecutionState\tInstallDate\tProcessId\tTerminationDate"
        rows = ('cmd.exe\tC:\\Windows\\system32\\cmd.exe /c ""C:\\Windows\\Temp\\mcp-3002.cmd" "\tcmd.exe\t1\tx\tC:\\Windows\\system32\\cmd.exe\tN/A\tN/A\t10\tN/A',
                'node.exe\tnode C:\\npm\\node_modules\\supergateway\\dist\\index.js --stdio "npx -y @modelcontextprotocol/server-filesystem C:\\data" --port 3000\tnode.exe\t1\tx\tC:\\node.exe\tN/A\tN/A\t11\tN/A')
        self.assertEqual(sorted(mev.parse_processes("\n".join((hdr,) + rows))), ["3000"])

    def test_no_backtracking(self):                              # finding 7
        import time
        t = time.time()
        prep.classify_probe(results("HTTP/1.1 200 OK\n\n" + " \n" * 50000), "h", "80", False)
        mev.parse_processes("node mcp-server-x" + " " * 20000 + "--port 8000")
        self.assertLess(time.time() - t, 2.0)

    def test_echo_check_only_on_body(self):                      # finding 8
        r = ('HTTP/1.1 200 OK\nMCP-Protocol-Version: 2025-06-18\nContent-Type: application/json\n\n{"jsonrpc":"2.0",'
             '"id":1,"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"srv"},"capabilities":{}}}')
        self.assertEqual(verdict(r), "definitive")

    def test_session_header_after_preamble(self):                # finding 9
        r = '{"jsonrpc":"2.0"}\n\nHTTP/1.1 200 OK\nMcp-Session-Id: abcdef123456\nContent-Type: text/event-stream\n\n'
        c = prep.classify_probe(results(r), "h", "8000", False)
        self.assertEqual(c["verdict"], "definitive")
        self.assertNotIn("abcdef123456", c["evidence"])          # session ids are credentials

    def test_sse_session_id_redacted_in_parsed_rows(self):
        xml = ('<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1</ID><IP>10.0.0.5</IP><DETECTION_LIST>'
               '<DETECTION><QID>48288</QID><PORT>8000</PORT><RESULTS>Model Context Protocol (MCP) Server detected.\n'
               'GET /sse HTTP/1.1\nHost: 10.0.0.5:8000\n\n\nevent: endpoint\ndata: /messages/?session_id=secret0123456'
               '</RESULTS></DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>')
        row = prep.parse([xml.encode()])[0]
        self.assertEqual(row["verdict"], "definitive")
        self.assertNotIn("secret0123456", row["evidence"])


class FetchCalls(unittest.TestCase):
    """Whole-subscription plan: ONE subscription-wide call (IDs only), then calls limited to those host IDs."""

    def test_one_subscription_walk(self):
        import types
        import mcp_detect_to_scan as m2t
        calls = []
        host = (b"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>" +
                b"".join(b"<HOST><ID>%d</ID></HOST>" % i for i in range(1, 651)) +
                b"</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>")

        def fake(api, auth, params, what, save_dir=None, fatal=True):
            calls.append(dict(params))
            return [host] if "ids" not in params else [b"<X/>"]
        old = m2t.prep.vm_detections
        m2t.prep.vm_detections = fake
        try:
            a = types.SimpleNamespace(from_xml=None, ids=None, ips=None, tags=None, save_xml=None)
            m2t.fetch(a, "https://qualysapi.example", "x")
        finally:
            m2t.prep.vm_detections = old
        whole = [c for c in calls if "ids" not in c]
        self.assertEqual(len(whole), 1)                              # was 2 (48288 with results + AI hosts)
        self.assertEqual(whole[0]["show_results"], "0")
        self.assertIn("48288", whole[0]["qids"].split(","))
        scoped = [c for c in calls if "ids" in c]
        self.assertEqual(len(scoped), 3)                             # 650 hosts / 300 per call
        self.assertTrue(all("48288" in c["qids"].split(",") and c["show_results"] == "1" for c in scoped))


class HostSelection(unittest.TestCase):
    """Step 1 selects hosts by the MCP QIDs only; --wide-host-selection adds every AI QID in ai_ig_qids.json."""

    def _step1_qids(self, **kw):
        import types
        import mcp_detect_to_scan as m2t
        calls = []
        def fake(api, auth, params, what, save_dir=None, fatal=True):
            calls.append(dict(params))
            return [b"<R/>"]
        old = m2t.prep.vm_detections
        m2t.prep.vm_detections = fake
        try:
            m2t.fetch(types.SimpleNamespace(**dict(dict(from_xml=None, ids=None, ips=None, tags=None, save_xml=None),
                                                   **kw)), "https://qualysapi.example", "x")
        finally:
            m2t.prep.vm_detections = old
        self.assertEqual(len(calls), 1)                              # no host found: step 2 is not called
        return calls[0]["qids"].split(",")

    def test_default_is_the_mcp_qids(self):
        import mcp_detect_to_scan as m2t
        self.assertEqual(m2t.ai_qids(), ["48288", "48301", "5004519"])
        self.assertEqual(self._step1_qids(), ["48288", "48301", "5004519"])
        self.assertEqual(self._step1_qids(wide_host_selection=False), ["48288", "48301", "5004519"])

    def test_wide_host_selection_adds_the_ai_list(self):
        import json
        import mcp_detect_to_scan as m2t
        with open(m2t.AI_QIDS_FILES[0]) as f:
            listed = set(json.load(f)["qids"])
        wide = self._step1_qids(wide_host_selection=True)
        self.assertEqual(set(wide), listed | set(m2t.MCP_SELECT_QIDS))
        self.assertIn("45649", wide)                                 # GPU: only with the flag
        self.assertNotIn("45649", m2t.ai_qids())

    def test_wide_host_selection_on_the_new_api(self):
        import types
        import mcp_detect_to_scan as m2t
        bodies = []
        old = m2t.prep.hld_detections
        m2t.prep.hld_detections = lambda gw, tok, body, *a, **k: bodies.append(body) or [b"<R/>"]
        try:
            for wide in (False, True):
                m2t.fetch(types.SimpleNamespace(from_xml=None, ids=None, ips=None, tags=None, save_xml=None,
                                                vm_api="new", scan_years=1, days=30, wide_host_selection=wide),
                          "https://api.example", "x", "https://gw.example", "tok")
        finally:
            m2t.prep.hld_detections = old
        self.assertEqual(sorted(bodies[0]["qidFilter"]["includeQids"]), [48288, 48301, 5004519])
        self.assertGreater(len(bodies[1]["qidFilter"]["includeQids"]), 3)

    def test_plan_flag(self):
        import mcp_detect_to_scan as m2t
        ap = m2t.build_parser()
        self.assertFalse(ap.parse_args(["plan"]).wide_host_selection)
        self.assertTrue(ap.parse_args(["plan", "--wide-host-selection"]).wide_host_selection)

    def test_evidence_qids_not_read(self):
        """QIDs that added nothing to any MCP row are not read (containers, listening, web replies, images,
        traceroute)."""
        read = set(mev.EVIDENCE_QIDS.split(",")) | set(mev.SUPPORT_QIDS)
        for q in ("48206", "370440", "45374", "12230", "13910", "45266", "86565", "45006", "123782"):
            self.assertNotIn(q, read)
        for q in ("45367", "45388", "45472", "48118", "82023", "45038", "45460", "90065", "48207", "993308"):
            self.assertIn(q, read)


def collapse(text):
    """RESULTS as the new host detection API returns it: blank lines removed."""
    import re
    return re.sub(r"\n[ \t]*\n+", "\n", text)


class NewDetectionApi(unittest.TestCase):
    """The new JSON host detection API: same verdicts from its (blank-line-free) RESULTS, classic XML layout."""
    CASES = [
        ("POST", "/mcp", 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"jsonrpc":"2.0","id":1,"result":'
                         '{"protocolVersion":"2025-06-18","serverInfo":{"name":"S","version":"1"}}}'),
        ("GET", "/sse", "event: endpoint\ndata: /messages/?session_id=ab12cd\n\n"),
        ("GET", "/sse", "HTTP/1.1 200 OK\nContent-Type: text/event-stream\n\nevent: endpoint\ndata: /message\n\n-CR-"),
        ("POST", "/mcp", 'HTTP/1.1 406 Not Acceptable\n\n{"jsonrpc":"2.0","error":{"code":-32000,"message":"Not '
                         'Acceptable: Client must accept both application/json and text/event-stream"},"id":null}'),
        ("GET", "/", '<!DOCTYPE html>\n<html><body>MCP-Protocol-Version: 2025-06-18</body></html>'),
        ("GET", "/", "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body>welcome</body></html>"),
        ("POST", "/mcp", 'HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer resource_metadata="https://x/.well-known/'
                         'oauth-protected-resource/mcp"\n\n{"error":"invalid_token"}'),
    ]

    def test_collapsed_results_same_verdict(self):
        for method, path, resp in self.CASES:
            full = results(resp, method=method, path=path)
            with self.subTest(path=path, resp=resp[:40]):
                self.assertEqual(prep.classify_probe(collapse(full), "10.0.0.5", "8000", False),
                                 prep.classify_probe(full, "10.0.0.5", "8000", False))

    def test_sse_fields_are_not_request_headers(self):
        r = collapse(results("event: endpoint\ndata: /message?sessionId=x\n\n-CR-", method="GET", path="/sse"))
        self.assertEqual(prep.classify_probe(r, "10.0.0.5", "8000", False)["verdict"], "definitive")

    def test_json_page_to_classic_xml(self):
        import xml.etree.ElementTree as ET
        page = {"hostListDetections": {"hostList": [
            {"id": "11", "ip": "10.0.0.5", "assetId": 99, "dns": "h1", "cloudProvider": "AWS",
             "metadata": {"type": "ec2", "attributes": [{"name": "region", "value": "us-east-1"}]},
             "detectionList": [{"qid": 48288, "port": 8000, "results": "x", "lastFoundDatetime": "2026-12-01T00:00:00Z"}]},
            {"id": "12", "ip": "10.0.0.6", "detectionList": []}]}}
        seen = set()
        root = ET.fromstring(prep.hld_to_xml(page, seen))
        hosts = list(root.iter("HOST"))
        self.assertEqual([h.findtext("ID") for h in hosts], ["11"])           # host without detections dropped
        h = hosts[0]
        self.assertEqual((h.findtext("ASSET_ID"), h.findtext("CLOUD_PROVIDER")), ("99", "AWS"))
        self.assertEqual(h.find(".//ATTRIBUTE").findtext("VALUE"), "us-east-1")
        d = h.find(".//DETECTION")
        self.assertEqual((d.findtext("QID"), d.findtext("PORT"), d.findtext("RESULTS")), ("48288", "8000", "x"))
        self.assertEqual(list(ET.fromstring(prep.hld_to_xml(page, seen)).iter("HOST")), [])   # same host, next window

    def test_scan_windows_under_12_months_contiguous_not_future(self):
        import datetime as dt, time
        p = lambda x: dt.datetime.strptime(x, "%Y-%m-%dT%H:%M:%SZ")
        now = time.time()
        w = prep.hld_windows(3 * 364, now)
        self.assertEqual(len(w), 3)
        for after, before in w:
            self.assertLessEqual((p(before) - p(after)).days, 364)
        self.assertEqual([b for _, b in w[1:]], [a for a, _ in w[:-1]])
        self.assertLess(p(w[0][1]), dt.datetime.utcfromtimestamp(now))          # the API refuses a future 'before'
        self.assertGreater(p(w[0][1]), dt.datetime.utcfromtimestamp(now - 3600))  # but includes today's scans

    def _args(self, **kw):
        import types
        return types.SimpleNamespace(**dict(dict(from_xml=None, ids=None, ips=None, tags=None, save_xml=None,
                                                 vm_api="auto", scan_years=1, days=30), **kw))

    def test_fetch_uses_new_api_then_host_ids(self):
        import mcp_detect_to_scan as m2t
        calls = []
        host = b"<R><HOST><ID>7</ID></HOST><HOST><ID>8</ID></HOST></R>"
        def fake(gw, tok, body, what, save_dir=None, years=1, max_pages=0, found_since=None):
            calls.append(dict(body, _found=found_since))
            return [host]
        old_h, old_c = m2t.prep.hld_detections, m2t.prep.vm_detections
        m2t.prep.hld_detections = fake
        m2t.prep.vm_detections = lambda *a, **k: self.fail("classic API called")
        try:
            m2t.fetch(self._args(tags="Cloud Agent"), "https://api.example", "x", "https://gw.example", "tok")
        finally:
            m2t.prep.hld_detections, m2t.prep.vm_detections = old_h, old_c
        self.assertEqual(len(calls), 4)
        self.assertFalse(calls[0]["showResults"])
        self.assertEqual(calls[0]["hostTarget"], {"tag": {"selectBy": "NAME", "includedNames": ["Cloud Agent"],
                                                          "includedJoin": "ANY"}})
        self.assertTrue(calls[1]["showResults"])
        self.assertEqual(calls[1]["hostTarget"], {"hostIds": [7, 8]})
        self.assertIn(48288, calls[1]["qidFilter"]["includeQids"])
        self.assertTrue(all(c["_found"] for c in calls[:2]))         # --days 30: Qualys filters by found date
        hint = calls[2]                                              # QID 48288 at any date, for MCP paths only
        self.assertIsNone(hint["_found"])
        self.assertEqual(hint["qidFilter"]["includeQids"], [48288])
        self.assertEqual(hint["hostTarget"], calls[0]["hostTarget"])  # same tag scope as the run
        cont = calls[3]                                              # containers of those hosts, any date
        self.assertIsNone(cont["_found"])
        self.assertEqual(cont["hostTarget"], {"hostIds": [7, 8]})
        self.assertEqual(set(cont["qidFilter"]["includeQids"]), {int(q) for q in m2t.mev.CONTAINER_QIDS})

    def test_no_hint_call_without_days(self):
        import mcp_detect_to_scan as m2t
        calls = []
        old_h = m2t.prep.hld_detections
        m2t.prep.hld_detections = lambda gw, tok, body, *a, **k: calls.append(body) or [b"<R><HOST><ID>7</ID></HOST></R>"]
        try:
            det, ev = m2t.fetch(self._args(days=0), "https://api.example", "x", "https://gw.example", "tok")
        finally:
            m2t.prep.hld_detections = old_h
        self.assertEqual(len(calls), 2)
        self.assertIs(det, ev)

    def test_found_since_follows_days(self):
        import mcp_detect_to_scan as m2t, datetime as dt
        got = dt.datetime.strptime(m2t.found_since(self._args(days=30)), "%Y-%m-%dT%H:%M:%SZ")
        self.assertAlmostEqual((dt.datetime.utcnow() - got).total_seconds(), 30 * 86400, delta=120)
        self.assertIsNone(m2t.found_since(self._args(days=0)))

    def test_new_api_request_body_and_paging(self):
        import json
        sent = []
        pages = [{"status": "success", "totalPages": "2", "nextPageRef": "https://gw.example/next?p=2",
                  "hostListDetections": {"hostList": [{"id": "1", "detectionList": [{"qid": 48288}]}]}},
                 {"status": "success", "totalPages": "2",
                  "hostListDetections": {"hostList": [{"id": "2", "detectionList": [{"qid": 48288}]}]}}]
        def fake_open(req, what):
            sent.append((req.get_method(), req.full_url, json.loads(req.data) if req.data else None))
            return pages[len(sent) - 1]
        old = prep._hld_open
        prep._hld_open = fake_open
        try:
            out = prep.hld_detections("https://gw.example", "tok", {"hostTarget": {"hostIds": [1, 2]}}, "t",
                                      found_since="2026-01-01T00:00:00Z")
        finally:
            prep._hld_open = old
        self.assertEqual(len(out), 2)
        self.assertEqual([m for m, _, _ in sent], ["POST", "GET"])              # page 2 = GET nextPageRef
        df = sent[0][2]["dateFilter"]
        self.assertEqual(df["detectionUpdatedDateTime"], {"after": "2026-01-01T00:00:00Z"})
        self.assertIn("scanDateTime", df)

    def test_classic_api_filters_by_found_date(self):
        import mcp_detect_to_scan as m2t
        classic = []
        old_c = m2t.prep.vm_detections
        m2t.prep.vm_detections = lambda api, auth, params, *a, **k: classic.append(params) or \
            [b"<R><HOST><ID>7</ID></HOST><HOST><ID>8</ID></HOST></R>"]
        try:
            m2t.fetch(self._args(vm_api="classic"), "https://api.example", "x", "https://gw.example", "tok")
            m2t.fetch(self._args(vm_api="classic", days=0), "https://api.example", "x", "https://gw.example", "tok")
        finally:
            m2t.prep.vm_detections = old_c
        # --days 30: host scope + evidence filtered by found date; the 48288 path-hint call is not
        self.assertEqual([("detection_processed_after" in c) for c in classic[:3]], [True, True, False])
        self.assertEqual(classic[2]["qids"], "48288")
        self.assertFalse(any("detection_processed_after" in c for c in classic[3:]))   # --days 0: no filter

    def test_fetch_falls_back_to_classic(self):
        import mcp_detect_to_scan as m2t
        classic = []
        def unavailable(*a, **k):
            raise m2t.prep.HLDUnavailable("HTTP 404")
        old_h, old_c = m2t.prep.hld_detections, m2t.prep.vm_detections
        m2t.prep.hld_detections = unavailable
        m2t.prep.vm_detections = lambda api, auth, params, *a, **k: classic.append(params) or [b"<R/>"]
        try:
            m2t.fetch(self._args(), "https://api.example", "x", "https://gw.example", "tok")
            self.assertEqual(len(classic), 1)
            with self.assertRaises(SystemExit):
                m2t.fetch(self._args(vm_api="new"), "https://api.example", "x", "https://gw.example", "tok")
        finally:
            m2t.prep.hld_detections, m2t.prep.vm_detections = old_h, old_c


class NewDetectionApiErrors(unittest.TestCase):
    """Error paths and input edge cases of the new host detection API client."""

    def _args(self, **kw):
        import types
        return types.SimpleNamespace(**dict(dict(from_xml=None, ids=None, ips=None, tags=None, save_xml=None,
                                                 vm_api="auto", scan_years=1, days=30), **kw))

    def _page(self, dets, **extra):
        return dict({"status": "success", "hostListDetections": {"hostList": [
            {"id": "1", "ip": "10.0.0.5", "detectionList": dets}]}}, **extra)

    def test_control_characters_still_valid_xml(self):
        import xml.etree.ElementTree as ET
        body = prep.hld_to_xml(self._page([{"qid": 48288, "port": 80, "results": "a\x1bb\x00c\ud800d"}]))
        self.assertEqual(ET.fromstring(body).find(".//RESULTS").text, "abcd")

    def test_ssl_boolean_becomes_classic_flag(self):
        import xml.etree.ElementTree as ET
        for v, want in ((True, "1"), ("true", "1"), (1, "1"), (False, "0"), ("0", "0")):
            body = prep.hld_to_xml(self._page([{"qid": 48288, "port": 8443, "ssl": v, "results": "x"}]))
            self.assertEqual(ET.fromstring(body).find(".//SSL").text, want, v)

    def _paged(self, second):
        calls = []
        def fake_open(req, what):
            calls.append(req.full_url)
            if len(calls) == 1:
                return self._page([{"qid": 48288}], nextPageRef=second)
            raise prep._Timeout()
        return calls, fake_open

    def test_later_page_timeout_is_a_vm_api_error(self):
        calls, fake = self._paged("https://gw.example/vmrs/next?p=2")
        old = prep._hld_open
        prep._hld_open = fake
        try:
            with self.assertRaises(prep.VMApiError):
                prep.hld_detections("https://gw.example", "tok", {"hostTarget": {"hostIds": [1]}}, "t")
        finally:
            prep._hld_open = old
        self.assertEqual(len(calls), 2)

    def test_next_page_on_another_server_not_followed(self):
        for nxt in ("https://evil.example/steal?p=2", "http://gw.example/vmrs/next?p=2", "file:///etc/passwd"):
            calls, fake = self._paged(nxt)
            old = prep._hld_open
            prep._hld_open = fake
            try:
                with self.assertRaises(prep.VMApiError, msg=nxt):
                    prep.hld_detections("https://gw.example", "tok", {"hostTarget": {"hostIds": [1]}}, "t")
            finally:
                prep._hld_open = old
            self.assertEqual(len(calls), 1, nxt)                    # the token never went to it

    def test_relative_next_page_is_resolved(self):
        calls, fake = self._paged("/vmrs/api/1.0/host/list/detections?requestId=x&pageNumber=2")
        old = prep._hld_open
        prep._hld_open = fake
        try:
            with self.assertRaises(prep.VMApiError):                 # page 2 times out in this fake
                prep.hld_detections("https://gw.example", "tok", {"hostTarget": {"hostIds": [1]}}, "t")
        finally:
            prep._hld_open = old
        self.assertTrue(calls[1].startswith("https://gw.example/vmrs/"))

    def test_http_404_means_unavailable_and_non_object_is_error(self):
        import io, urllib.error
        def raise_404(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b"{}"))
        class R(io.BytesIO):
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): pass
        old = prep.urllib.request.urlopen
        try:
            prep.urllib.request.urlopen = raise_404
            with self.assertRaises(prep.HLDUnavailable):
                prep._hld_open(prep.urllib.request.Request("https://gw.example/x"), "t")
            prep.urllib.request.urlopen = lambda req, timeout=None: R(b"[1, 2]")
            with self.assertRaises(prep.VMApiError):
                prep._hld_open(prep.urllib.request.Request("https://gw.example/x"), "t")
        finally:
            prep.urllib.request.urlopen = old

    def test_api_error_falls_back_in_auto_and_stops_with_new(self):
        import mcp_detect_to_scan as m2t
        classic = []
        def broken(*a, **k):
            raise m2t.prep.VMApiError("ai-hosts: HTTP 400 VMRS-5002 bad request")
        old_h, old_c = m2t.prep.hld_detections, m2t.prep.vm_detections
        m2t.prep.hld_detections = broken
        m2t.prep.vm_detections = lambda api, auth, params, *a, **k: classic.append(params) or [b"<R/>"]
        try:
            m2t.fetch(self._args(), "https://api.example", "x", "https://gw.example", "tok")
            self.assertEqual(len(classic), 1)
            with self.assertRaises(SystemExit) as cm:
                m2t.fetch(self._args(vm_api="new"), "https://api.example", "x", "https://gw.example", "tok")
            self.assertIn("VMRS-5002", str(cm.exception))
        finally:
            m2t.prep.hld_detections, m2t.prep.vm_detections = old_h, old_c

    def test_ids_or_ips_with_tags_use_classic(self):
        """The new API's host target is host IDs OR tags; the classic API narrows the IDs by the tags."""
        import mcp_detect_to_scan as m2t
        classic = []
        old_h, old_c = m2t.prep.hld_detections, m2t.prep.vm_detections
        m2t.prep.hld_detections = lambda *a, **k: self.fail("new API called with --ids + --tags")
        m2t.prep.vm_detections = lambda api, auth, params, *a, **k: classic.append(params) or [b"<R/>"]
        try:
            m2t.fetch(self._args(ids="7,8", tags="Prod"), "https://api.example", "x", "https://gw.example", "tok")
            m2t.fetch(self._args(ips="10.0.0.1", tags="Prod"), "https://api.example", "x", "https://gw.example", "tok")
            with self.assertRaises(SystemExit):
                m2t.fetch(self._args(ids="7", tags="Prod", vm_api="new"), "https://api.example", "x",
                          "https://gw.example", "tok")
        finally:
            m2t.prep.hld_detections, m2t.prep.vm_detections = old_h, old_c
        self.assertTrue(classic and all(c.get("tag_set_include") == "Prod" for c in classic))

    def test_non_numeric_ids_rejected(self):
        import mcp_detect_to_scan as m2t
        with self.assertRaises(SystemExit):
            m2t.fetch(self._args(ids="7,abc"), "https://api.example", "x", "https://gw.example", "tok")


class GatewayTokenRenewal(unittest.TestCase):
    """Long VMDR reads: the gateway token is renewed before it expires and when the gateway answers 401."""

    def _page(self, nxt=None):
        d = {"status": "success", "hostListDetections": {"hostList": [{"id": "1", "detectionList": [{"qid": 48288}]}]}}
        return dict(d, nextPageRef=nxt) if nxt else d

    def test_renews_when_old(self):
        clock = [1000.0]
        minted = []
        t = prep.GatewayToken(lambda: minted.append(1) or f"tok{len(minted)}", "tok0", now=lambda: clock[0])
        self.assertEqual(t.get(), "tok0")
        clock[0] += prep.TOKEN_MAX_AGE - 60
        self.assertEqual(t.get(), "tok0")
        clock[0] += 120
        self.assertEqual(t.get(), "tok1")
        self.assertEqual(len(minted), 1)

    def test_renews_once_on_401_and_resends(self):
        sent = []
        def fake_open(req, what):
            sent.append(req.get_header("Authorization"))
            if len(sent) == 1:
                return self._page("https://gw.example/vmrs/next?p=2")
            if len(sent) == 2:
                raise prep._Unauthorized()
            return self._page()
        t = prep.GatewayToken(lambda: "fresh", "stale")
        old = prep._hld_open
        prep._hld_open = fake_open
        try:
            out = prep.hld_detections("https://gw.example", t, {"hostTarget": {"hostIds": [1]}}, "t")
        finally:
            prep._hld_open = old
        self.assertEqual(len(out), 2)
        self.assertEqual(sent, ["Bearer stale", "Bearer stale", "Bearer fresh"])
        self.assertEqual(t.renewals, 1)

    def test_gives_up_after_one_renewal(self):
        calls = []
        def always_401(req, what):
            calls.append(1)
            raise prep._Unauthorized()
        old = prep._hld_open
        prep._hld_open = always_401
        try:
            with self.assertRaises(prep.VMApiError):
                prep.hld_detections("https://gw.example", prep.GatewayToken(lambda: "x", "y"),
                                    {"hostTarget": {"hostIds": [1]}}, "t")
            with self.assertRaises(prep.VMApiError):                 # a plain string token cannot be renewed
                prep.hld_detections("https://gw.example", "y", {"hostTarget": {"hostIds": [1]}}, "t")
        finally:
            prep._hld_open = old
        self.assertEqual(len(calls), 3)

    def test_first_401_is_unauthorized(self):
        import io, urllib.error
        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 401, "x", {}, io.BytesIO(b"{}"))
        old = prep.urllib.request.urlopen
        prep.urllib.request.urlopen = fake_urlopen
        try:
            with self.assertRaises(prep._Unauthorized):
                prep._hld_open(prep.urllib.request.Request("https://gw.example/x"), "t")
        finally:
            prep.urllib.request.urlopen = old

    def test_401_on_a_retried_request_does_not_exit(self):
        import io, urllib.error
        codes = iter([503, 401])
        def fake_urlopen(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, next(codes), "x", {}, io.BytesIO(b"{}"))
        old_u, old_s = prep.urllib.request.urlopen, prep.time.sleep
        prep.urllib.request.urlopen, prep.time.sleep = fake_urlopen, lambda s: None
        try:
            with self.assertRaises(prep._Unauthorized):
                prep._hld_open(prep.urllib.request.Request("https://gw.example/x"), "t")
        finally:
            prep.urllib.request.urlopen, prep.time.sleep = old_u, old_s



# ---------------------------------------------------------------- process identity, ports, paths, names, auth
HDR = "User\tPID\tCPU\tMEM\tVSZ\tRSS\tTTY\tSTAT\tETIME\tSTART\tTIME\tCOMMAND\tRealPath\tPackageName\tVersion\tArguments\t"


def ps(exe, args):
    return f"root\t7\t0\t0\t1\t1\t?\tSsl\t1\tWed\t0:01\t{exe}\t{exe}\t \t \t{args}\t"


class FolderOnlyName(unittest.TestCase):
    def test_install_folder_is_not_an_mcp_name(self):            # non-MCP programs under an mcp-named folder
        for cmd in ("/opt/mcp-tools/venvs/litellm/bin/python /opt/mcp-tools/venvs/litellm/bin/litellm --port 4000",
                    "/opt/mcp-tools/venvs/x/bin/python -m pylsp --tcp --host 0.0.0.0 --port 2087",
                    '"C:\\Program Files\\aria2\\aria2c.exe" --enable-rpc --dir=C:\\ProgramData\\mcp-tools\\aria2'):
            self.assertEqual(mev.mcp_strength(cmd), "folder", cmd)

    def test_flag_value_is_not_an_mcp_name(self):                # '--auth realm-mcp' names a realm, not the program
        self.assertEqual(mev.mcp_strength("/opt/x/python /opt/x/api.py --port 9000 --auth realm-mcp"), "folder")

    def test_program_script_package_image_child_are_names(self):
        for cmd in ("/usr/local/bin/mcpgo-server -transport streamable -addr 0.0.0.0:9000",
                    "/usr/bin/python3 /usr/local/bin/mcp-proxy --host 0.0.0.0 --port 9001 -- docker run -i --rm mcp/time",
                    "node /srv/app/node_modules/supergateway/dist/index.js --stdio 'python s.py' --port 9002",
                    "/home/u/.local/share/pipx/venvs/mcp/bin/python /srv/s.py --port 9003",
                    "/srv/venv/bin/python -m mcp_server_fetch --port 9004",
                    "/srv/venv/bin/python /srv/server.py --port 9005 --name github-mcp"):
            self.assertEqual(mev.mcp_strength(cmd), "name", cmd)

    def test_transport_flag_is_its_own_class(self):
        self.assertEqual(mev.mcp_strength("/usr/bin/php /opt/mcp-x/server.php --transport sse --port 9006"), "flag")

    def test_spring_mcp_disabled_is_not_mcp(self):
        self.assertEqual(mev.mcp_strength("java -jar /opt/a/spring-mcp-app.jar --spring.ai.mcp.server.enabled=false"), "")

    def test_folder_only_stays_potential(self):
        procs = mev.parse_processes("\n".join((HDR, ps(
            "/opt/mcp-x/v/bin/python", "/opt/mcp-x/v/bin/python /opt/mcp-x/decoy.py --host 0.0.0.0 --port 9100 --path /api"))))
        ev = dict(processes={k: dict(v, qid="45565", last="x") for k, v in procs.items()},
                  containers=[], listening={"9100"}, net_open=set(), has_listen_data=True, last={})
        c = mev.host_candidates(ev)[0]["9100"]
        self.assertEqual(c["confidence"], "potential")
        self.assertIn("folder", c["note"])


class PortsPathsNames(unittest.TestCase):
    def test_listen_address_forms(self):
        self.assertEqual(mev.port_in("mcpgo -transport sse -addr 0.0.0.0:9310"), "9310")
        self.assertEqual(mev.port_in("McpServer --urls http://0.0.0.0:5000"), "5000")
        self.assertEqual(mev.port_in("java -jar mcp.jar --server.port=8085"), "8085")
        self.assertEqual(mev.bind_of("mcp-x -addr 127.0.0.1:9000"), "127.0.0.1")

    def test_loopback_listen_address_is_dropped(self):
        out = mev.parse_processes("\n".join((HDR, ps("/usr/local/bin/mcp-go", "-transport sse -addr 127.0.0.1:9200"))))
        self.assertNotIn("9200", out)

    def test_path_from_argv_and_bridge_defaults(self):
        self.assertEqual(mev.transport_of("python s.py --transport sse --path /api/mcp --port 1")[1:], ("/api/mcp", True))
        self.assertEqual(mev.transport_of("supergateway --stdio x --port 1 --ssePath /events")[1:], ("/events", True))
        self.assertEqual(mev.transport_of("supergateway --stdio x --outputTransport streamableHttp "
                                          "--streamableHttpPath /gw/mcp --port 1")[1:], ("/gw/mcp", True))
        self.assertEqual(mev.transport_of("/usr/local/bin/mcp-proxy --host 0.0.0.0 --port 9301 --stateless -- "
                                          "docker run -i mcp/x")[1:], ("/mcp", True))
        self.assertEqual(mev.transport_of("python s.py --port 1")[1:], ("/mcp", False))

    def test_names(self):
        self.assertEqual(mev.mcp_name("mcp-proxy --port 1 -- docker run -i --rm --memory 384m -e A=b mcp/s3-tables:1"),
                         "s3-tables")
        self.assertEqual(mev.mcp_name("npm exec supergateway@4.5.0 --stdio /usr/local/bin/uvx mcp-server-time@1 "
                                      "--port 1"), "mcp-server-time")
        self.assertEqual(mev.mcp_name("python s.py --port 1 --name py-default"), "py-default")
        self.assertEqual(mev.mcp_name("supergateway --stdio /opt/a/b/rmcp-x --transport stdio --port 1"), "rmcp-x")

    def test_auth_kind_from_argv_value_never_kept(self):
        self.assertEqual(mev.auth_of("python s.py --port 1 --auth bearer --token-file /run/s/t"), "bearer")
        self.assertEqual(mev.auth_of("supergateway --stdio x --port 1 --apiKey SECRETVALUE123"), "api-key")
        self.assertEqual(mev.auth_of("python s.py --port 1 --no-auth"), "")
        self.assertNotIn("SECRETVALUE123", mev.redact("supergateway --stdio x --port 1 --apiKey SECRETVALUE123"))


class ListenersAndContainers(unittest.TestCase):
    def test_windows_netstat_owner(self):
        t = ("Proto  Local Address          Foreign Address        State\n"
             "TCP    0.0.0.0:9312          0.0.0.0:0              LISTENING\n[McpServer.exe]\n"
             "TCP    127.0.0.1:9313        0.0.0.0:0              LISTENING\n[mcp-local.exe]\n"
             "TCP    0.0.0.0:445            0.0.0.0:0              LISTENING\nCan not obtain ownership information\n")
        self.assertEqual(mev.parse_listen_owners(t), {"9312": "mcpserver.exe"})

    def test_owner_listener_becomes_candidate(self):
        ev = dict(processes={}, containers=[], listening={"9312"}, net_open=set(), has_listen_data=True,
                  last={"45472": "2026-12-22T00:00:00Z"}, listen_owner={"9312": "mcpserver.exe"},
                  portless=[dict(cmd='"C:\\a\\McpServer.exe" --stateless', exe="mcpserver.exe", qid="45517",
                                 last="2026-12-22T00:00:00Z")])
        c = mev.host_candidates(ev)[0]
        self.assertIn("9312", c)
        self.assertIn("netstat", c["9312"]["note"])

    def test_loopback_only_listener_dropped(self):
        loop = set()
        lst = mev.parse_listening("tcp LISTEN 0 4096 127.0.0.1:19331 0.0.0.0:*\ntcp LISTEN 0 511 0.0.0.0:9331 0.0.0.0:*\n",
                                  loop)
        procs = mev.parse_processes("\n".join((HDR, ps("/usr/bin/java", "-jar /a/spring-mcp.jar --server.port=19331 "
                                                                         "--spring.ai.mcp.server.protocol=SYNC"))))
        ev = dict(processes={k: dict(v, qid="45565", last="x") for k, v in procs.items()}, containers=[],
                  listening=lst, loopback=loop, net_open=set(), has_listen_data=True, last={})
        self.assertNotIn("19331", mev.host_candidates(ev)[0])

    def test_name_match_with_a_container_does_not_hide_a_host_process(self):
        procs = mev.parse_processes("\n".join((HDR, ps("node", "npm exec supergateway@4.5.0 --stdio "
                                                                 "/usr/local/bin/uvx mcp-server-time@1 --port 9311"))))
        ev = dict(processes={k: dict(v, qid="45565", last="x") for k, v in procs.items()},
                  containers=[dict(name="t", image="mcp/time", command="mcp-server-time", status="Up 1 h", pub=[],
                                   unpub=[], qid="45367", last="x")],
                  listening={"9311"}, net_open=set(), has_listen_data=True, last={})
        self.assertEqual(mev.host_candidates(ev)[0]["9311"]["path"], "/sse")


class MergeScannerRecord(unittest.TestCase):
    def test_scanner_record_folds_into_agent_host(self):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tool"))
        import mcp_detect_to_scan as m
        empty = dict(processes={}, containers=[], listening=set(), net_open=set(), reached=set(), last={},
                     has_listen_data=False, scanner_scan={}, portless=[], listen_owner={})
        hosts = {"1": dict(ip="10.0.0.5", public_ip="198.51.100.7", asset_id="a1"),
                 "2": dict(ip="198.51.100.7", dns="public-198-51-100-7.example")}
        ev = {"1": dict(empty, processes={"9000": {}}, has_listen_data=True),
              "2": dict(empty, net_open={"9000"}, scanner_scan=dict(start="2026-12-22T00:00:00Z"))}
        d48 = {("2", "9000"): [dict(host_id="2", verdict="definitive")]}
        out = m.merge_scanner_records(hosts, {}, ev, d48, {"1"}, empty)
        self.assertEqual(out, {"2": "1"})
        self.assertIn(("1", "9000"), d48)
        self.assertIn("9000", ev["1"]["net_open"])
        self.assertIn(("198.51.100.7", "9000"), ev["1"]["reached"])

    def test_shared_address_is_not_merged(self):
        import mcp_detect_to_scan as m
        empty = dict(processes={}, containers=[], listening=set(), net_open=set(), reached=set(), last={},
                     has_listen_data=False, scanner_scan={}, portless=[], listen_owner={})
        hosts = {"1": dict(public_ip="198.51.100.7"), "3": dict(public_ip="198.51.100.7"), "2": dict(ip="198.51.100.7")}
        ev = {"1": dict(empty), "3": dict(empty), "2": dict(empty)}
        self.assertEqual(m.merge_scanner_records(hosts, {}, ev, {}, {"1", "3"}, empty), {})



# ---------------------------------------------------------------- QID 48288 agent lines, services, images, software
def host_xml(*detections, hid="7", ip="10.0.0.5"):
    """One VM detection XML page: detections are (qid, results) or (qid, results, port)."""
    from xml.sax.saxutils import escape
    dets = "".join(f"<DETECTION><QID>{d[0]}</QID>" + (f"<PORT>{d[2]}</PORT>" if len(d) > 2 else "") +
                   f"<LAST_FOUND_DATETIME>2026-12-20T00:00:00Z</LAST_FOUND_DATETIME><RESULTS>{escape(d[1])}</RESULTS>"
                   "</DETECTION>" for d in detections)
    return (f"<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>{hid}</ID><IP>{ip}</IP><DETECTION_LIST>"
            f"{dets}</DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>").encode()


def psline(cmd, env="LANG=C.UTF-8 PATH=/usr/bin HOME=/root"):
    return f"root      4242  0.1  0.5 123456 45678 ?        Ssl  Dec21   1:02 {cmd} {env}"


AGENT48 = "\n\n".join(("MCP Server detected",
    psline("/usr/bin/python3 /usr/local/bin/mcp-proxy --host 0.0.0.0 --port 9401 -- docker run -i --rm "
           "-e REGION=x mcp/fetch", "LANG=C.UTF-8 API_TOKEN=s3cr3tvalue123 USER_AGENT=npm/10 node/v24 linux x64"),
    psline("node /opt/node/bin/mcp-server-everything streamableHttp", "PORT=9402 HOME=/home/app"),
    psline("/srv/venv/bin/python /srv/weather-mcp/server.py --host 127.0.0.1 --port 9403"),
    psline("/srv/venv/bin/python -m example_mcp --port 9404 --api-key abcdefSECRET99")))


class AgentProcessLines(unittest.TestCase):
    def test_environment_is_cut_from_the_command(self):
        cmd, env = mev.split_env("node s.js --port 1 LANG=C TOKEN=abc DESC=a b c")
        self.assertEqual(cmd, "node s.js --port 1")
        self.assertIn("TOKEN=abc", env)
        self.assertEqual(mev.split_env("docker run -e A=b -e C=d mcp/x PATH=/bin")[0], "docker run -e A=b -e C=d mcp/x")
        self.assertEqual(mev.split_env("env PORT=1 python s.py HOME=/root")[0], "env PORT=1 python s.py")

    def test_48288_agent_lines_are_processes(self):
        ev = mev.collect([host_xml(("48288", AGENT48))])["7"]
        self.assertEqual(set(ev["processes"]), {"9401", "9402", "9404"})       # 9403 binds loopback only
        self.assertEqual(ev["processes"]["9401"]["path"], "/mcp")              # mcp-proxy server mode
        self.assertEqual(ev["processes"]["9401"]["server"], "fetch")
        self.assertEqual(ev["processes"]["9402"]["qid"], "48288")             # port from the environment (PORT=)

    def test_nothing_from_the_environment_or_a_secret_flag_is_kept(self):
        ev = mev.collect([host_xml(("48288", AGENT48))])["7"]
        out = repr(ev)
        for bad in ("s3cr3tvalue123", "API_TOKEN", "USER_AGENT", "node/v24", "linux x64", "HOME=", "abcdefSECRET99"):
            self.assertNotIn(bad, out)

    def test_server_everything_global_command_has_a_known_path(self):
        ev = mev.collect([host_xml(("48288", AGENT48))])["7"]
        self.assertEqual((ev["processes"]["9402"]["path"], ev["processes"]["9402"]["path_known"]), ("/mcp", True))
        self.assertEqual(mev.transport_of("node /usr/bin/mcp-server-everything sse")[:2], ("sse", "/sse"))

    def test_48288_with_a_port_is_a_network_result_not_a_process_list(self):
        ev = mev.collect([host_xml(("48288", "HTTP/1.1 200 OK\n\n" + psline("python mcp_srv.py --port 9405"),
                                    "9405"))])["7"]
        self.assertEqual(ev["processes"], {})


SVC45460 = "\n".join(('"acpid.service","ACPI event daemon ","loaded/active/running"',
                      '"weather-mcp-9501.service","Weather tools","loaded/active/running"',
                      '"\u25cf","failed Docs bridge","docs-mcp.service/loaded/failed"',
                      '"minecraft-panel.service","Minecraft MCP mod tools","loaded/active/running"',
                      '"tools-api.service","Model Context Protocol server for tools","loaded/active/running"',
                      '"numcpus-agent.service","CPU counter","loaded/active/running"'))
SVC90065 = "\n".join(("Name Status Description ", "AppIDSvc   Application Identity ",
                      "McpManagementService   McpManagementService ", "Example Agent   Example Agent ",
                      "McpFiles started MCP file server ", "W32Time started Windows Time "))


class ServicesImagesSoftware(unittest.TestCase):
    def test_systemd_units(self):
        svc = mev.parse_services(SVC45460)
        self.assertEqual(len(svc), 6)
        self.assertEqual(svc[2], dict(name="docs-mcp.service", desc="Docs bridge", state="loaded/failed"))
        self.assertEqual({x["name"] for x in svc if mev.is_mcp_service(x)},
                         {"weather-mcp-9501.service", "docs-mcp.service", "tools-api.service"})

    def test_decoy_with_mcp_in_the_description_only_is_not_mcp(self):
        self.assertFalse(mev.is_mcp_service(dict(name="minecraft-panel.service", desc="Minecraft MCP mod tools")))
        self.assertFalse(mev.is_mcp_service(dict(name="numcpus-agent.service", desc="CPU counter")))

    def test_windows_services(self):
        svc = mev.parse_services(SVC90065)
        self.assertIn(dict(name="Example Agent", desc="Example Agent", state=""), svc)
        self.assertEqual([x["name"] for x in svc if mev.is_mcp_service(x)], ["McpFiles"])   # not Windows' own

    def test_images(self):
        t = ("REPOSITORY_-_TAG_-_IMAGE ID_-_CREATED AT_-_SIZE\nmcp/fetch_-_latest_-_sha256:ab_-_2026-01-01_-_1MB\n"
             "example/numcpus_-_1_-_sha256:cd_-_2026-01-01_-_1MB\n<none>_-_<none>_-_sha256:ef_-_2026-01-01_-_1MB")
        imgs = mev.parse_images(t)
        self.assertEqual(len(imgs), 2)
        self.assertEqual([i["repo"] for i in imgs if mev.mcp_named(i["repo"])], ["mcp/fetch"])

    def test_software_kinds(self):
        kinds = {n: mev.software_kind(n) for n in (
            "@modelcontextprotocol/server-memory", "weather-mcp-server", "@example/mcp", "mcp", "mcp-types",
            "@modelcontextprotocol/sdk", "github.com/example/mcp-go", "fastmcp", "supergateway", "mcp-proxy",
            "github.com/example/numcpus", "jinja2")}
        self.assertEqual(kinds, {"@modelcontextprotocol/server-memory": "server", "weather-mcp-server": "server",
                                 "@example/mcp": "server", "mcp": "sdk", "mcp-types": "sdk",
                                 "@modelcontextprotocol/sdk": "sdk", "github.com/example/mcp-go": "sdk",
                                 "fastmcp": "sdk", "supergateway": "bridge", "mcp-proxy": "bridge",
                                 "github.com/example/numcpus": "", "jinja2": ""})

    def test_generic_module_name_gives_way_to_the_container_name(self):
        c = dict(name="tools_remote", image="example/tools", command="sh -c 'uvicorn mcpserver:app --port 8000'")
        self.assertEqual(mev.container_server(c), "tools_remote")
        self.assertEqual(mev.container_server(dict(c, command="npx -y @modelcontextprotocol/server-memory")),
                         "server-memory")
        self.assertEqual(mev.software_kind("github.com/example/weather-mcp-server/v2"), "server")

    def test_software_list(self):
        t = ("SoftwareName\tSoftwareVersion\tTechnologyName\t\n@modelcontextprotocol/server-memory\t2.2.4\tNode.js\t\n"
             "mcp\t1.27.1\tPython\t\njinja2\t3.0.3\tPython\t")
        self.assertEqual(mev.parse_software(t)[1], dict(name="mcp", version="1.27.1", tech="Python"))


def support_pages():
    procs = "\n".join((HDR, ps("/srv/venv/bin/python", "/srv/venv/bin/python /srv/app/server.py --transport sse --port 9501"),
                       ps("node", "node /usr/lib/node_modules/supergateway/dist/index.js --stdio "
                                  "npx -y @modelcontextprotocol/server-memory --port 9502")))
    imgs = "REPOSITORY_-_TAG_-_IMAGE ID_-_CREATED AT_-_SIZE\nmcp/github_-_latest_-_sha256:ab_-_2026-01-01_-_1MB"
    soft = ("SoftwareName\tSoftwareVersion\tTechnologyName\t\n@modelcontextprotocol/server-memory\t2.2.4\tNode.js\t\n"
            "mcp\t1.27.1\tPython\t\nsupergateway\t4.5.0\tNode.js\t")
    listen = "tcp LISTEN 0 5 0.0.0.0:9501 0.0.0.0:*\ntcp LISTEN 0 5 0.0.0.0:9502 0.0.0.0:*\n"
    return [host_xml(("45565", procs), ("45388", listen), ("45460", SVC45460), ("48207", imgs), ("993308", soft))]


class SupportingEvidence(unittest.TestCase):
    def cands(self, pages):
        import types
        import mcp_detect_to_scan as m
        a = types.SimpleNamespace(days=0, scanner="auto", appliance=None)
        return {c["port"]: c for c in m.build(a, pages, pages, m.DEFAULT_VERDICTS, None, None, None, None)[0]}

    def test_supporting_column_and_name_from_service(self):
        c = self.cands(support_pages())
        self.assertEqual(set(c), {"9501", "9502"})                            # the image alone adds no row
        self.assertIn("systemd unit weather-mcp-9501.service", c["9501"]["supporting"])
        self.assertEqual(c["9501"]["server"], "weather-mcp-9501")            # name from the service with its port
        self.assertIn("package @modelcontextprotocol/server-memory 2.2.4", c["9502"]["supporting"])
        self.assertIn("bridge supergateway 4.5.0", c["9502"]["supporting"])

    def test_sdk_list_only_on_potential_process_rows(self):
        procs = "\n".join((HDR, ps("/srv/venv/bin/python", "/srv/venv/bin/python /srv/app/run.py --transport http "
                                                           "--port 9503")))
        soft = "SoftwareName\tSoftwareVersion\tTechnologyName\t\nmcp\t1.27.1\tPython\t"
        c = self.cands([host_xml(("45565", procs), ("993308", soft))])["9503"]
        self.assertEqual(c["confidence"], "potential")                       # path not in the command
        self.assertIn("MCP libraries on the host: mcp 1.27.1", c["supporting"])

    def test_confidence_does_not_change(self):
        pages = support_pages()
        plain = self.cands([host_xml(*[(q, t) for q, t in [
            (d.findtext("QID"), d.findtext("RESULTS")) for d in __import__("xml.etree.ElementTree", fromlist=["x"])
            .fromstring(pages[0]).iter("DETECTION")] if q in ("45565", "45388")])])
        withs = self.cands(pages)
        self.assertEqual({p: c["confidence"] for p, c in plain.items()},
                         {p: c["confidence"] for p, c in withs.items()})

    def test_image_or_package_alone_is_never_a_server(self):
        imgs = "REPOSITORY_-_TAG_-_IMAGE ID_-_CREATED AT_-_SIZE\nmcp/github_-_latest_-_sha256:ab_-_2026-01-01_-_1MB"
        soft = "SoftwareName\tSoftwareVersion\tTechnologyName\t\n@modelcontextprotocol/server-memory\t2.2.4\tNode.js\t"
        self.assertEqual(self.cands([host_xml(("48207", imgs), ("993308", soft), ("45460", SVC45460))]), {})

    def test_running_mcp_service_with_a_listening_port_is_potential(self):
        svc = '"mcp-9601.service","Docs tools","loaded/active/running"\n"mcp-9602.service","x","loaded/active/running"'
        listen = "tcp LISTEN 0 5 0.0.0.0:9601 0.0.0.0:*\ntcp LISTEN 0 5 127.0.0.1:9602 0.0.0.0:*\n"
        c = self.cands([host_xml(("45460", svc), ("45388", listen))])
        self.assertEqual(set(c), {"9601"})                                    # 9602 listens on loopback only
        self.assertEqual((c["9601"]["confidence"], c["9601"]["source"]), ("potential", "service QID 45460"))

    def test_service_without_listener_or_mcp_name_adds_nothing(self):
        svc = ('"mcp-9603.service","Docs tools","loaded/active/running"\n'
               '"tools-9604.service","Model Context Protocol server","loaded/active/running"\n'
               '"mcp-9605.service","Stopped tools","loaded/inactive/dead"')
        listen = "tcp LISTEN 0 5 0.0.0.0:9604 0.0.0.0:*\ntcp LISTEN 0 5 0.0.0.0:9605 0.0.0.0:*\n"
        self.assertEqual(self.cands([host_xml(("45460", svc), ("45388", listen))]), {})

    def test_unmatched_items_become_a_note(self):
        notes = mev.attach_support({}, mev.collect_support(support_pages())["7"])
        self.assertTrue(any("mcp/github" in n for n in notes))

    def test_folder_only_process_is_not_promoted_by_a_service(self):
        procs = "\n".join((HDR, ps("/opt/mcp-tools/v/bin/python", "/opt/mcp-tools/v/bin/python /opt/mcp-tools/api.py "
                                                                  "--port 9501 --path /api")))
        c = self.cands([host_xml(("45565", procs), ("45388", "tcp LISTEN 0 5 0.0.0.0:9501 0.0.0.0:*\n"),
                                 ("45460", SVC45460))])
        self.assertEqual(c["9501"]["confidence"], "potential")
        self.assertIn("folder", c["9501"]["note"])


# ---------------------------------------------------------------- review of 1.5.0: regression tests
def _empty_ev():
    return dict(processes={}, containers=[], listening=set(), net_open=set(), reached=set(), last={},
                has_listen_data=False, scanner_scan={}, portless=[], listen_owner={}, loopback_procs=[])


def _cands(procs_text, listening, **kw):
    procs = mev.parse_processes("\n".join((HDR, procs_text)), **kw)
    ev = dict(_empty_ev(), processes={k: dict(v, qid="45565", last="x") for k, v in procs.items() if k.isdigit()},
              listening=set(listening), has_listen_data=True)
    return mev.host_candidates(ev)[0]


def _host(hid, ip, dets, asset_id="", public_ip="", found="2026-12-20T00:00:00Z"):
    """One HOST element: dets are (qid, results[, port[, last found]])."""
    from xml.sax.saxutils import escape
    md = (f"<METADATA><EC2><ATTRIBUTE><NAME>latest/meta-data/public-ipv4</NAME><VALUE>{public_ip}</VALUE></ATTRIBUTE>"
          f"</EC2></METADATA>") if public_ip else ""
    out = "".join(f"<DETECTION><QID>{d[0]}</QID>" + (f"<PORT>{d[2]}</PORT>" if len(d) > 2 and d[2] else "") +
                  f"<LAST_FOUND_DATETIME>{d[3] if len(d) > 3 else found}</LAST_FOUND_DATETIME>"
                  f"<RESULTS>{escape(d[1])}</RESULTS></DETECTION>" for d in dets)
    return (f"<HOST><ID>{hid}</ID><ASSET_ID>{asset_id}</ASSET_ID><IP>{ip}</IP>{md}<DETECTION_LIST>{out}"
            f"</DETECTION_LIST></HOST>")


def _page(*hosts):
    return ("<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>" + "".join(hosts) +
            "</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>").encode()


def _build(pages, scanner="auto", days=0, cutoff=None, csam=None, scanner_lookup=None, support_lookup=None):
    import types
    import mcp_detect_to_scan as m
    a = types.SimpleNamespace(days=days, scanner=scanner, appliance=None)
    lookup = (lambda ids: {i: csam[i] for i in ids if i in csam}) if csam is not None else None
    return {c["port"]: c for c in m.build(a, pages, pages, m.DEFAULT_VERDICTS, cutoff, lookup, lambda: [],
                                          scanner_lookup, support_lookup)[0]}


class TransportFlagOnly(unittest.TestCase):                      # B1
    def test_transport_flag_without_an_mcp_word_stays_potential(self):
        for args, port in (("-transport http -addr 0.0.0.0:9000 -base-path /api", "9000"),
                           ("--transport sse --port 9001 --path /events", "9001")):
            self.assertEqual(mev.mcp_strength("/usr/local/bin/myapi " + args), "transport")
            c = _cands(ps("/usr/local/bin/myapi", args), {port})[port]
            self.assertEqual(c["confidence"], "potential")
            self.assertIn("--transport", c["note"])
        self.assertEqual(mev.mcp_strength("java -jar billing.jar --transport http --server.port=8443 --endpoint /b"),
                         "transport")

    def test_real_mcp_commands_still_likely(self):
        for exe, args, port in (("/usr/bin/php", "/opt/mcp-x/server.php --transport sse --port 9006", "9006"),
                                ("/usr/local/bin/mcpgo-server", "-transport sse -addr 0.0.0.0:9007", "9007"),
                                ("node", "node /srv/weather-mcp/dist/index.js --transport sse --port 9008", "9008")):
            self.assertEqual(_cands(ps(exe, args), {port})[port]["confidence"], "likely", args)

    def test_qualys_flagged_agent_line_keeps_a_transport_flag(self):
        self.assertEqual(mev.mcp_strength("/usr/local/bin/tools --transport sse --port 9009", flagged=True), "flag")
        ev = mev.collect([host_xml(("48288", "MCP Server detected\n\n" +
                                    psline("/usr/local/bin/tools --transport sse --port 9009 --path /sse")))])["7"]
        self.assertEqual(ev["processes"]["9009"]["strength"], "flag")


class LongCommandLines(unittest.TestCase):                       # B2
    def assertFast(self, fn, arg, limit=0.5):
        import time
        t0 = time.perf_counter()
        fn(arg)
        self.assertLess(time.perf_counter() - t0, limit, f"{fn.__name__} on {arg[:40]!r}...")

    def test_200_flags_after_mcp_proxy_parse_fast(self):
        line = "/usr/bin/python3 /usr/local/bin/mcp-proxy " + " ".join(f"--flag-{i} value{i}" for i in range(200))
        for fn in (mev.mcp_strength, mev.transport_of, mev.mcp_name, mev.identity, mev.port_in, mev.redact,
                   mev.auth_of, mev.bind_of):
            self.assertFast(fn, line)
        self.assertFast(mev.parse_processes, "\n".join((HDR, ps("/usr/bin/python3", line))))
        self.assertFast(mev.parse_processes, psline(line))

    def test_adversarial_words_parse_fast(self):
        for unit in ("--a ", "--a b ", "mcp-proxy ", "mcp_", "MCP", "mcp-server-everything", "a.", "a-", "x-mcp",
                     "token", "--token", "supergateway --stdio ", "a/", "@a", "MCP_", "mcp:", "1:"):
            cmd = ("mcp-proxy " + unit * 2000)[:5000]
            for fn in (mev.mcp_strength, mev.transport_of, mev.mcp_name, mev.port_in, mev.redact, mev.split_env,
                       mev.command_of, mev.bind_of):
                self.assertFast(fn, cmd)

    def test_command_is_cut_before_matching(self):
        self.assertLessEqual(len(mev.command_of(psline("node /srv/mcp-server.js " + "x" * 50000))), mev.MAX_CMD)
        rows = mev.process_rows("\n".join((HDR, ps("node", "node /srv/mcp-server.js " + "y" * 50000))))
        self.assertLessEqual(len(rows[0][0]), mev.MAX_CMD)


class MergeExposureAndWindow(unittest.TestCase):                 # B3, S1
    def setUp(self):
        import mcp_detect_to_scan as m
        self.m = m
        m.log = lambda *a: None

    def test_port_seen_only_on_the_private_address_is_not_external(self):
        hosts = {"1": dict(ip="10.0.0.5", public_ip="198.51.100.7", asset_id="a1"), "2": dict(ip="198.51.100.7")}
        ev = {"1": dict(_empty_ev(), processes={"8000": {}}, has_listen_data=True, net_open={"8000"}),
              "2": dict(_empty_ev(), net_open={"443"})}
        self.assertEqual(self.m.merge_scanner_records(hosts, {}, ev, {}, {"1"}, _empty_ev()), {"2": "1"})
        self.assertNotIn(("198.51.100.7", "8000"), ev["1"]["reached"])
        self.assertIn(("198.51.100.7", "443"), ev["1"]["reached"])
        self.assertEqual(mev.exposure(hosts["1"], "8000", ev["1"]["reached"]), "external-unverified")
        self.assertEqual(mev.exposure(hosts["1"], "443", ev["1"]["reached"]), "external")

    def test_internally_seen_port_not_external_in_build(self):
        listen = "tcp LISTEN 0 5 0.0.0.0:8000 0.0.0.0:*\n"
        procs = "\n".join((HDR, ps("node", "node /srv/mcp-server.js --port 8000 --path /mcp")))
        page = _page(_host("1", "10.0.0.5", [("45565", procs), ("45388", listen), ("82023", "8000\tunknown\n")],
                           public_ip="198.51.100.7"),
                     _host("2", "198.51.100.7", [("82023", "443\thttps\n")]))
        c = _build([page])["8000"]
        self.assertEqual(c["exposure"], "external-unverified")

    def test_current_csam_public_ip_wins_over_the_host_record(self):
        hosts = {"1": dict(ip="10.0.0.5", public_ip="198.51.100.7", asset_id="11"), "2": dict(ip="198.51.100.9"),
                 "3": dict(ip="198.51.100.7")}
        ev = {"1": dict(_empty_ev(), processes={"8000": {}}, has_listen_data=True),
              "2": dict(_empty_ev(), net_open={"8000"}), "3": dict(_empty_ev(), net_open={"8000"})}
        out = self.m.merge_scanner_records(hosts, {"11": dict(public_ip="198.51.100.9")}, ev, {}, {"1"}, _empty_ev())
        self.assertEqual(out, {"2": "1"})                     # the old address .7 is not host 1's any more

    def test_address_claimed_by_a_host_outside_the_agent_set_is_not_merged(self):
        hosts = {"1": dict(ip="10.0.0.5", public_ip="198.51.100.7"), "4": dict(ip="10.0.0.6", public_ip="198.51.100.7"),
                 "2": dict(ip="198.51.100.7")}
        ev = {"1": dict(_empty_ev(), processes={"8000": {}}), "4": _empty_ev(), "2": dict(_empty_ev(), net_open={"1"})}
        self.assertEqual(self.m.merge_scanner_records(hosts, {}, ev, {}, {"1"}, _empty_ev()), {})

    def test_scanner_data_older_than_the_agent_window_is_not_merged(self):
        hosts = {"1": dict(ip="10.0.0.5", public_ip="198.51.100.7"), "2": dict(ip="198.51.100.7")}
        ev = {"1": dict(_empty_ev(), processes={"8000": {}}, last={"45565": "2026-12-20T00:00:00Z"}),
              "2": dict(_empty_ev(), net_open={"8000"}, last={"82023": "2026-09-01T00:00:00Z"})}
        self.assertEqual(self.m.merge_scanner_records(hosts, {}, ev, {}, {"1"}, _empty_ev()), {})
        self.assertNotIn("8000", ev["1"]["net_open"])
        ev["2"]["last"]["82023"] = "2026-12-01T00:00:00Z"     # within 30 days of the agent's evidence
        self.assertEqual(self.m.merge_scanner_records(hosts, {}, ev, {}, {"1"}, _empty_ev()), {"2": "1"})

    def test_with_days_the_cutoff_is_the_window(self):
        from datetime import datetime, timezone
        hosts = {"1": dict(ip="10.0.0.5", public_ip="198.51.100.7"), "2": dict(ip="198.51.100.7")}
        ev = {"1": dict(_empty_ev(), processes={"8000": {}}, last={"45565": "2026-12-20T00:00:00Z"}),
              "2": dict(_empty_ev(), net_open={"8000"}, last={"82023": "2026-12-10T00:00:00Z"})}
        cutoff = datetime(2026, 12, 15, tzinfo=timezone.utc)
        self.assertEqual(self.m.merge_scanner_records(hosts, {}, ev, {}, {"1"}, _empty_ev(), cutoff), {})


class EnvironmentCut(unittest.TestCase):                         # S2, N7
    def test_name_value_arguments_are_not_the_environment(self):
        for cmd in ("uv run --with mcp==1.6 server.py --transport sse --port 8000 --path /sse",
                    "mcp-proxy --port 9000 -- docker run -i --rm --mount type=bind,src=/data,dst=/data mcp/filesystem",
                    "docker run --label k=v -p 8000:8000 mcp/x", "helm upgrade x --set image.tag=1 --set A=B chart",
                    "docker run -e API_KEY=x --build-arg V=1 mcp/y", "make PORT=8000 --jobs 2"):
            self.assertEqual(mev.split_env(cmd), (cmd, ""), cmd)
        self.assertEqual(mev.transport_of(mev.command_of(psline(
            "uv run --with mcp==1.6 server.py --transport sse --port 8000 --path /sse")))[1], "/sse")
        self.assertEqual(mev.mcp_name("mcp-proxy --port 9000 -- docker run -i --rm --mount type=bind,src=/d,dst=/d "
                                      "mcp/filesystem"), "filesystem")

    def test_trailing_environment_is_still_cut(self):
        self.assertEqual(mev.split_env("node s.js --port 1 --verbose LANG=C PATH=/bin HOME=/root")[0],
                         "node s.js --port 1 --verbose LANG=C")
        self.assertEqual(mev.command_of(psline("node s.js --port 1 --verbose", "LANG=C PATH=/bin HOME=/root")),
                         "node s.js --port 1 --verbose")
        cmd, env = mev.split_env("node mcp.js --port 1 BASH_FUNC_x%%=() {  echo mcp-server --port 2; } LANG=C")
        self.assertEqual(cmd, "node mcp.js --port 1")
        for line in AGENT48.split("\n\n")[1:]:
            self.assertNotRegex(mev.command_of(line), r"HOME=|PATH=|API_TOKEN|USER_AGENT|node/v24|linux x64")


class SupportingEvidenceFetch(unittest.TestCase):                # S3
    def test_support_qids_are_not_in_the_evidence_call(self):
        ev = set(mev.EVIDENCE_QIDS.split(","))
        self.assertFalse(ev & set(mev.SUPPORT_QIDS))

    def test_support_read_only_for_candidate_hosts_and_services_for_listening_hosts(self):
        listen = "tcp LISTEN 0 5 0.0.0.0:9501 0.0.0.0:*\ntcp LISTEN 0 5 0.0.0.0:9601 0.0.0.0:*\n"
        procs = "\n".join((HDR, ps("node", "node /srv/mcp-server.js --port 9501 --path /mcp")))
        page = _page(_host("1", "10.0.0.5", [("45565", procs), ("45388", listen)]),
                     _host("2", "10.0.0.6", [("45388", listen)]),
                     _host("3", "10.0.0.7", [("45565", "\n".join((HDR, ps("sshd", "/usr/sbin/sshd -D"))))]))
        calls = []
        svc = '"mcp-9601.service","Docs tools","loaded/active/running"'

        def lookup(ids, svc_ids):
            calls.append((ids, svc_ids))
            return [_page(_host("2", "10.0.0.6", [("45460", svc)]))]
        c = _build([page], support_lookup=lookup)
        self.assertEqual(calls, [(["1"], ["2"])])
        self.assertEqual(set(c), {"9501", "9601"})             # 9601 from host 2's service rule

    def test_fetch_support_uses_the_api_of_the_evidence_call(self):
        import types
        from unittest import mock
        import mcp_detect_to_scan as m
        a = types.SimpleNamespace(vm_api_used="classic", save_xml=None, days=0, tags=None, scan_years=1)
        with mock.patch.object(m, "detections", return_value=["p"]) as d:
            self.assertEqual(m.fetch_support(a, "api", "auth", "gw", "tok", ["7", "8"], mev.SUPPORT_QIDS, "s"), ["p"])
        self.assertEqual(d.call_args[0][2], ",".join(mev.SUPPORT_QIDS))
        self.assertEqual(d.call_args[1]["ids"], ["7", "8"])
        a.vm_api_used = "new"
        with mock.patch.object(prep, "hld_detections", return_value=["q"]) as h:
            self.assertEqual(m.fetch_support(a, "api", "auth", "gw", "tok", ["7"], mev.SERVICE_QIDS, "s"), ["q"])
        body = h.call_args[0][2]
        self.assertEqual((body["hostTarget"], body["qidFilter"]["includeQids"]), ({"hostIds": [7]}, [45460, 90065]))
        self.assertEqual(m.fetch_support(a, "api", "auth", "gw", "tok", [], mev.SERVICE_QIDS, "s"), [])

    def test_parse_reads_only_the_asked_qids(self):
        from unittest import mock
        page = host_xml(("45565", "x"), ("993308", "SoftwareName\tSoftwareVersion\n" + "a\t1\n" * 10))
        with mock.patch.object(prep, "classify_agent", side_effect=AssertionError("parsed")):
            self.assertEqual(prep.parse([page], qids={prep.QID_SERVER}), [])


class LoopbackBinds(unittest.TestCase):                          # S4
    def test_loopback_forms(self):
        for cmd in ("mcp-server-x --host=localhost:8000 --port 8000", "mcp-server-x --host 127.0.0.2 --port 8000",
                    "mcp-server-x --host 0:0:0:0:0:0:0:1 --port 8000", "mcp-server-x --host '[::1]' --port 8000",
                    "mcp-server-x --listen [::1]:8000", "mcp-server-x --bind 127.0.0.1 --port 8000",
                    "mcp-x -addr 127.0.0.1:9000"):
            self.assertTrue(mev.is_loopback(mev.bind_of(cmd)), cmd)
        for cmd in ("mcp-server-x --host 0.0.0.0 --port 8000", "mcp-server-x --bind 10.0.0.5 --port 8000",
                    "mcp-server-x --listen [::]:8000"):
            self.assertFalse(mev.is_loopback(mev.bind_of(cmd)), cmd)

    def test_loopback_process_is_noted(self):
        procs = mev.parse_processes("\n".join((HDR, ps("/srv/venv/bin/python",
                                                       "/srv/weather-mcp/server.py --host 127.0.0.1 --port 9403"))))
        self.assertNotIn("9403", procs)
        ev = dict(_empty_ev(), loopback_procs=[dict(p, qid="45565", last="x") for p in procs["loopback"]])
        out, notes = mev.host_candidates(ev)
        self.assertEqual(out, {})
        self.assertTrue(any("9403" in n and "loopback" in n for n in notes), notes)

    def test_loopback_only_host_is_noted_in_the_run_log(self):
        import mcp_detect_to_scan as m
        procs = "\n".join((HDR, ps("/srv/venv/bin/python", "/srv/weather-mcp/server.py --host 127.0.0.1 --port 9403")))
        logged = []
        with unittest.mock.patch.object(m, "log", side_effect=lambda *a: logged.append(" ".join(map(str, a)))):
            self.assertEqual(_build([host_xml(("45565", procs))]), {})
        self.assertTrue(any("9403" in x and "loopback" in x for x in logged), logged)

    def test_loopback_listeners(self):
        loop = set()
        ports = mev.parse_listening("tcp LISTEN 0 5 127.0.0.2:9701 0.0.0.0:*\ntcp6 0 0 ::1:9702 :::* LISTEN\n"
                                    "tcp LISTEN 0 5 [::ffff:127.0.0.1]:9703 [::]:*\ntcp LISTEN 0 5 0.0.0.0:9704 0.0.0.0:*\n",
                                    loop)
        self.assertEqual((ports, loop), ({"9704"}, {"9701", "9702", "9703"}))


class AuthKindOnly(unittest.TestCase):                           # S5
    def test_auth_value_is_never_kept(self):
        import mcp_detect_to_scan as m
        for cmd, kind in (("mcp-x --auth-mode jwt_k9Zq2SigningKeyValue --port 1", "jwt"),
                          ("mcp-x --auth-type oauth2SecretValue77 --port 1", "oauth"),
                          ("mcp-x --auth api_key --port 1", "api-key"), ("mcp-x --auth=XAuth --port 1", "token")):
            self.assertEqual(mev.auth_of(cmd), kind, cmd)
            self.assertIn(kind, mev.AUTH_VOCAB)
        self.assertEqual(mev.auth_kind("jwt_k9Zq2SigningKeyValue"), "jwt")
        self.assertEqual(mev.auth_kind("SomethingElse123"), "unknown")
        note = m.auth_note(dict(action="create", auth_hint="jwt_k9Zq2SigningKeyValue"))
        self.assertNotIn("k9zq2", note.lower())
        self.assertIn("AUTH REQUIRED (jwt", note)
        self.assertIn("QID 48288 auth challenge", m.auth_note(dict(action="create", auth_hint=m.AUTH_48288)))


class PortlessRedacted(unittest.TestCase):                       # N1
    def test_portless_command_is_redacted_and_keeps_the_kind(self):
        out = mev.parse_processes("\n".join((HDR, ps("C:\\a\\McpServer.exe",
                                                     "C:\\a\\McpServer.exe --api-key ghsecretvalue99 --auth bearer"))))
        self.assertNotIn("ghsecretvalue99", repr(out))
        self.assertEqual(out["portless"][0]["auth"], "bearer")
        self.assertIn("<redacted>", out["portless"][0]["cmd"])


class MoreNits(unittest.TestCase):
    def test_stronger_process_replaces_the_evidence(self):                # N2
        out = mev.parse_processes("\n".join((HDR, ps("/srv/v/bin/python", "/opt/mcp-x/a.py --port 9801 --path /x"),
                                             ps("node", "node /srv/mcp-server-y.js --port 9801 --path /y"))))
        self.assertEqual((out["9801"]["strength"], out["9801"]["path"]), ("name", "/y"))
        self.assertIn("mcp-server-y", out["9801"]["cmd"])

    def test_old_handshake_name_does_not_rename_a_row(self):              # N3
        from datetime import datetime, timezone
        init = results('HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"jsonrpc":"2.0","id":1,"result":{'
                       '"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"OldName","version":"1"}}}')
        procs = "\n".join((HDR, ps("node", "node /srv/mcp-server-new.js --port 8000 --path /mcp")))
        page = _page(_host("1", "10.0.0.5", [("45565", procs, "", "2026-12-21T00:00:00Z"),
                                              ("45388", "tcp LISTEN 0 5 0.0.0.0:8000 0.0.0.0:*\n", "",
                                               "2026-12-21T00:00:00Z"),
                                              ("48288", init, "8000", "2026-11-01T00:00:00Z")]))
        c = _build([page], days=10, cutoff=datetime(2026, 12, 15, tzinfo=timezone.utc))["8000"]
        self.assertNotEqual(c["server"], "OldName")
        self.assertIn("mcp-server-new", c["server"])
        self.assertNotEqual(c["confidence"], "confirmed")

    def test_no_scanner_history_for_external_scans(self):                  # N4 + scanner-history skip
        procs = "\n".join((HDR, ps("node", "node /srv/mcp-server.js --port 8000 --path /mcp")))
        page = _page(_host("1", "10.0.0.5", [("45565", procs), ("45388", "tcp LISTEN 0 5 0.0.0.0:8000 0.0.0.0:*\n"),
                                              ("45038", "Start time: Mon, Dec 21 2026, 00:00:00 GMT")]))
        seen = []
        lookup = lambda want, apps: seen.append(dict(want)) or {}
        _build([page], scanner="EXTERNAL", scanner_lookup=lookup)
        self.assertEqual(seen, [])
        _build([page], scanner="auto", scanner_lookup=lookup)          # internal host: its scanner is looked up
        self.assertEqual(list(seen[0]), ["1"])

    def test_service_port_known_only_to_csam(self):                       # N5
        svc = '"mcp-9701.service","Docs tools","loaded/active/running"'
        page = _page(_host("1", "10.0.0.5", [("45460", svc), ("45388", "tcp LISTEN 0 5 0.0.0.0:22 0.0.0.0:*\n")],
                           asset_id="11"))
        csam = {"11": dict(open_ports={"9701"}, port_seen={}, instance_state="", public_ip="", public_dns="",
                           cloud_provider="")}
        self.assertIn("9701", _build([page], csam=csam))

    def test_package_folder_above_dist_is_the_name(self):                  # N6
        cmd = "node /srv/mcp-server-postgres/build/index.js --port 3001"
        self.assertEqual(mev.mcp_strength(cmd), "name")
        self.assertEqual(mev.mcp_name(cmd), "mcp-server-postgres")
        self.assertEqual(mev.mcp_strength("node /srv/app/dist/index.js --port 3001"), "")


if __name__ == "__main__":
    unittest.main()

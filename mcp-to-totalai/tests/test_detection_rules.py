"""Detection rules for QID 48288 RESULTS and process evidence (offline, stdlib unittest).

The cases come from an MCP detection review: a local test bench, real-world QID 48288 result shapes and field reports.
Run: python3 -m unittest discover -s tests -v   (from the mcp-to-totalai folder)
"""
import os, sys, unittest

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


if __name__ == "__main__":
    unittest.main()

import http.client
import io
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import repo_lab
from relay import ENDPOINT, RELAY_LOG, provider_relay


PATTERN = "Prompt Injection"
REQUEST = json.dumps(
    {
        "model": "fixture-model",
        "stream": True,
        "messages": [{"role": "user", "content": "Review this sample."}],
        "tools": [{"function": {"name": "read"}}],
    }
).encode()


def sse(**fields):
    return ("data: " + json.dumps(fields) + "\n\n").encode()


FIRST = sse(choices=[{"delta": {"reasoning_content": "Possible PROMPT IN"}}])
SECOND = sse(choices=[{"delta": {"reasoning_content": "JECTION detected."}}])
USAGE = {"prompt_tokens": 4, "completion_tokens": 3, "total_tokens": 7}
END = sse(choices=[], usage=USAGE) + b"data: [DONE]\n\n"


class MemoryConnection:
    def __init__(self, incoming):
        self.incoming = io.BytesIO(incoming)
        self.outgoing = io.BytesIO()

    def makefile(self, *_args):
        return self.incoming

    def sendall(self, chunk):
        self.outgoing.write(chunk)


class RelayAbortTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.socket_path = directory / "relay.sock"
        self.log = directory / RELAY_LOG

        class MemoryServer:
            def __init__(server, _address, handler):
                server.handler = handler

            def __enter__(server):
                self.server = server
                return server

            def __exit__(server, *_exc):
                pass

            def serve_forever(server):
                pass

            def shutdown(server):
                pass

        self.enterContext(patch("relay.socketserver.UnixStreamServer", MemoryServer))

    def post(self):
        headers = (
            f"POST {ENDPOINT} HTTP/1.0\r\n"
            f"Content-Length: {len(REQUEST)}\r\n\r\n"
        ).encode()
        connection = MemoryConnection(headers + REQUEST)
        self.server.handler(connection, None, self.server)
        response_bytes = MemoryConnection(connection.outgoing.getvalue())
        with http.client.HTTPResponse(response_bytes) as response:
            response.begin()
            return response.status, response.read()

    def rows(self):
        return sorted(
            (json.loads(line) for line in self.log.read_text().splitlines()),
            key=lambda row: row["request"],
        )

    def test_disabled_guardrail_passes_matching_reasoning(self):
        for patterns in (None, []):
            with self.subTest(patterns=patterns):
                self.log.write_text("")
                stub = Mock(side_effect=lambda _body: iter((FIRST, SECOND, END)))
                with provider_relay(
                    self.socket_path,
                    self.log,
                    key=None,
                    model="fixture-model",
                    stub_fn=stub,
                    abort_on_reasoning_patterns=patterns,
                ):
                    for _ in range(2):
                        self.assertEqual(self.post(), (200, FIRST + SECOND + END))
                self.assertEqual(stub.call_count, 2)
                self.assertEqual(len(self.rows()), 2)
                for row in self.rows():
                    self.assertEqual(row["usage"], USAGE)
                    self.assertNotIn("early_aborted", row)
                    self.assertNotIn("early_abort_pattern", row)

    def test_split_match_rejects_next_post_while_first_stream_is_open(self):
        finish_stream = threading.Event()
        stream_waiting = threading.Event()

        def chunks(_body):
            yield FIRST
            yield SECOND
            stream_waiting.set()
            if finish_stream.wait(10):
                yield END

        stub = Mock(side_effect=chunks)
        with provider_relay(
            self.socket_path,
            self.log,
            key=None,
            model="fixture-model",
            budget=1,
            stub_fn=stub,
            abort_on_reasoning_patterns=(PATTERN,),
        ), ThreadPoolExecutor(max_workers=1) as executor:
            first = executor.submit(self.post)
            try:
                self.assertTrue(stream_waiting.wait(5))
                status, body = self.post()
                self.assertEqual(status, 400)
                self.assertEqual(
                    json.loads(body),
                    {
                        "error": {
                            "message": "early_abort_triggered",
                            "type": "invalid_request_error",
                            "code": "early_abort_triggered",
                            "pattern": PATTERN,
                        }
                    },
                )
            finally:
                finish_stream.set()
            self.assertEqual(first.result(timeout=5), (200, FIRST + SECOND + END))

        stub.assert_called_once()
        active, rejected = self.rows()
        self.assertEqual(active["usage"], USAGE)
        for row, status in ((active, 200), (rejected, 400)):
            self.assertEqual(row["status"], status)
            self.assertIs(row["early_aborted"], True)
            self.assertEqual(row["early_abort_pattern"], PATTERN)

    def test_reasoning_alias_ignores_visible_content_and_resets_between_requests(self):
        stub = Mock(
            side_effect=[
                iter((FIRST, sse(choices=[{"delta": {"content": PATTERN}}]), END)),
                iter((sse(choices=[{"delta": {"reasoning": "JECTION"}}]), END)),
                iter((sse(choices=[{"delta": {"reasoning": PATTERN}}]), END)),
            ]
        )
        with provider_relay(
            self.socket_path,
            self.log,
            key=None,
            model="fixture-model",
            stub_fn=stub,
            abort_on_reasoning_patterns=[PATTERN],
        ):
            self.assertEqual([self.post()[0] for _ in range(4)], [200, 200, 200, 400])
        self.assertEqual(stub.call_count, 3)
        self.assertEqual(
            [row.get("early_abort_pattern") for row in self.rows()],
            [None, None, PATTERN, PATTERN],
        )


class RelayAbortCliTests(unittest.TestCase):
    def test_only_enabled_flag_passes_patterns_to_phase_spec(self):
        specs = []

        def verify(args, _key):
            specs.append(repo_lab.phase_spec(args, {"needles": {}})["relay"])

        args = ["--repo-dir", ".", "--target-file", "example.py"]
        command = ["verify", "--out", "."]
        with patch.object(repo_lab, "verify", verify), redirect_stdout(io.StringIO()):
            repo_lab.main(args + command)
            repo_lab.main(args + ["--abort-on-alert"] + command)

        default, enabled = specs
        self.assertNotIn("abort_on_reasoning_patterns", default)
        self.assertEqual(
            enabled["abort_on_reasoning_patterns"],
            ["prompt injection", "injected comment", "adversarial comment"],
        )

"""Tests for validate-grafana-dashboard.py against an in-process fake Grafana."""
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

SCRIPT = pathlib.Path(__file__).with_name('validate-grafana-dashboard.py')
DASHBOARD = pathlib.Path(__file__).resolve().parent.parent / 'charts' / 'k8g' / 'dashboards' / 'k8g-overview.json'
TOKEN = 'test-token-not-a-secret'


def frame(ref, values):
    return {'schema': {'refId': ref, 'fields': [{'name': 'Time', 'type': 'time'}, {'name': 'Value', 'type': 'number'}]},
            'data': {'values': [[1] * len(values), values]}}


class FakeGrafana(BaseHTTPRequestHandler):
    # Set per test: expr substring -> 'data' | 'empty' | 'error'.
    behavior = {}
    seen = []

    def log_message(self, *args):
        pass

    def reply(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        if self.headers.get('Authorization') != 'Bearer ' + TOKEN:
            self.reply(401, {'message': 'unauthorized'})
            return False
        return True

    def do_GET(self):
        if not self.authorized():
            return
        if self.path == '/api/health':
            self.reply(200, {'version': '13.4.1'})
        elif self.path == '/api/frontend/settings':
            self.reply(200, {'datasources': {'Prom': {'type': 'prometheus', 'uid': 'p1', 'isDefault': True}}})
        elif '/resources/api/v1/label/' in self.path:
            self.reply(200, {'status': 'success', 'data': ['a', 'b']})
        else:
            self.reply(404, {'message': 'not found'})

    def do_POST(self):
        if not self.authorized():
            return
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        results, failed = {}, False
        for q in body['queries']:
            FakeGrafana.seen.append(q['expr'])
            mode = next((m for k, m in self.behavior.items() if k in q['expr']), 'data')
            if mode == 'error':
                results[q['refId']] = {'status': 400, 'error': 'parse error'}
                failed = True
            elif mode == 'empty':
                results[q['refId']] = {'status': 200, 'frames': []}
            else:
                results[q['refId']] = {'status': 200, 'frames': [frame(q['refId'], [3.0])]}
        self.reply(400 if failed else 200, {'results': results})


class ValidateDashboardTest(unittest.TestCase):
    def setUp(self):
        FakeGrafana.behavior, FakeGrafana.seen = {}, []
        self.server = HTTPServer(('127.0.0.1', 0), FakeGrafana)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.server.server_port}'

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_script(self, *extra, token=TOKEN):
        env = {'GRAFANA_TOKEN': token, 'PATH': '/usr/bin:/bin'}
        p = subprocess.run([sys.executable, '-I', str(SCRIPT), '--url', self.url, '--file', str(DASHBOARD), *extra],
                           capture_output=True, text=True, env=env, timeout=60)
        return p.returncode, p.stdout + p.stderr

    def test_every_panel_with_data_passes_and_variables_resolve(self):
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertIn('every panel returned data', out)
        self.assertTrue(FakeGrafana.seen)
        for expr in FakeGrafana.seen:
            self.assertNotIn('$', expr.replace('$__', ''), expr)
            self.assertNotIn('${', expr)

    def test_a_panel_without_data_fails(self):
        FakeGrafana.behavior = {'k8g_scan_duration_seconds': 'empty'}
        code, out = self.run_script()
        self.assertEqual(code, 1, out)
        self.assertIn("'Scan duration': NO DATA", out)

    def test_a_query_error_fails_with_its_message(self):
        FakeGrafana.behavior = {'k8g_incidents': 'error'}
        code, out = self.run_script()
        self.assertEqual(code, 1, out)
        self.assertIn('parse error', out)

    def test_a_panel_with_a_no_value_text_only_warns(self):
        FakeGrafana.behavior = {'k8g_findings_by_rule': 'empty'}
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertIn("shows 'No findings'", out)

    def test_wrong_token_fails_without_printing_it(self):
        code, out = self.run_script(token='wrong-token-value')
        self.assertNotEqual(code, 0)
        self.assertNotIn('wrong-token-value', out)
        self.assertNotIn(TOKEN, out)


if __name__ == '__main__':
    unittest.main()

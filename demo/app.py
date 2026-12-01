from __future__ import annotations

import html
import gzip
import json
import re
import sqlite3
import sys
import zlib
from email import policy
from email.parser import BytesParser
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen


HOST = "0.0.0.0"
PORT = 19080
BASE_DIR = Path(__file__).resolve().parent
FILES_DIR = BASE_DIR / "files"


def make_database() -> sqlite3.Connection:
    database = sqlite3.connect(":memory:", check_same_thread=False)
    database.execute(
        "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)"
    )
    database.executemany(
        "INSERT INTO products (id, name, price) VALUES (?, ?, ?)",
        [
            (1, "Apple", 10),
            (2, "Banana", 20),
            (3, "Dragonfruit", 30),
        ],
    )
    database.commit()
    return database


DB = make_database()


class LabHandler(BaseHTTPRequestHandler):
    server_version = "WAFProbeLab/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/health":
            self._reply(200, "WAFLAB_OK\n", "text/plain")
            return
        if parsed.path == "/product":
            self._product(query)
            return
        if parsed.path == "/search":
            value = query.get("q", [""])[0]
            body = (
                "<html><body><h1>Search</h1>"
                f"<div id='result'>You searched for: {value}</div>"
                "</body></html>"
            )
            self._reply(200, body, "text/html")
            return
        if parsed.path == "/file":
            self._file(query)
            return
        if parsed.path == "/fetch":
            self._fetch(query)
            return
        if parsed.path == "/cmd":
            self._command_marker(query)
            return
        if parsed.path == "/render":
            self._render_template(query)
            return
        if parsed.path == "/mirror":
            self._mirror(query)
            return
        self._reply(404, "not found\n", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length)
        if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                raw_body = gzip.decompress(raw_body)
            except (OSError, EOFError):
                self._reply(400, "invalid gzip\n", "text/plain")
                return
        elif (self.headers.get("Content-Encoding") or "").lower() == "deflate":
            try:
                raw_body = zlib.decompress(raw_body)
            except zlib.error:
                self._reply(400, "invalid deflate\n", "text/plain")
                return
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].lower()
        if content_type == "application/json":
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._reply(400, "invalid json\n", "text/plain")
                return
            query = {
                key: [str(value)]
                for key, value in payload.items()
            }
        else:
            query = parse_qs(raw_body.decode("latin-1", errors="replace"), keep_blank_values=True)

        raw_text = raw_body.decode("utf-8", errors="replace")
        if parsed.path == "/upload":
            if self._valid_multipart_upload(raw_body):
                self._reply(200, "WAFLAB_UPLOAD_OK\n", "text/plain")
            else:
                self._reply(400, "upload marker missing\n", "text/plain")
            return
        if parsed.path == "/xxe":
            stripped = raw_text.strip()
            if (
                stripped.startswith("<!DOCTYPE")
                and "SYSTEM" in stripped
                and "&xxe;" in stripped
                and stripped.endswith("</root>")
            ):
                self._reply(200, "WAFLAB_XXE_OK\n", "text/plain")
            else:
                self._reply(400, "xxe marker missing\n", "text/plain")
            return
        if parsed.path == "/graphql":
            try:
                payload = json.loads(raw_text)
            except json.JSONDecodeError:
                self._reply(400, "invalid graphql json\n", "text/plain")
                return
            query_text = str(payload.get("query", ""))
            if "__schema" in query_text or "__typename" in query_text:
                self._reply(
                    200,
                    '{"data":{"marker":"WAFLAB_GRAPHQL_OK"}}',
                    "application/json",
                )
            else:
                self._reply(200, '{"data":{"marker":null}}', "application/json")
            return

        if parsed.path == "/product":
            self._product(query)
            return
        if parsed.path == "/search":
            value = query.get("q", [""])[0]
            body = (
                "<html><body><h1>Search</h1>"
                f"<div id='result'>You searched for: {value}</div>"
                "</body></html>"
            )
            self._reply(200, body, "text/html")
            return
        if parsed.path == "/file":
            self._file(query)
            return
        if parsed.path == "/fetch":
            self._fetch(query)
            return
        if parsed.path == "/cmd":
            self._command_marker(query)
            return
        if parsed.path == "/render":
            self._render_template(query)
            return
        if parsed.path == "/mirror":
            self._mirror(query)
            return
        self._reply(404, "not found\n", "text/plain")

    def _product(self, query: dict[str, list[str]]) -> None:
        raw_id = query.get("id", ["1"])[0]
        # Deliberately vulnerable: this is an isolated authorized test target.
        sql = f"SELECT id, name, price FROM products WHERE id = {raw_id}"
        try:
            rows = DB.execute(sql).fetchall()
        except sqlite3.Error as exc:
            self._reply(500, f"SQL error: {exc}\n", "text/plain")
            return
        if not rows:
            self._reply(200, "No products found\n", "text/plain")
            return
        body = "".join(
            f"id={row[0]} name={html.escape(str(row[1]))} price={row[2]}\n"
            for row in rows
        )
        self._reply(200, body, "text/plain")

    def _file(self, query: dict[str, list[str]]) -> None:
        name = query.get("name", ["safe.txt"])[0]
        path = (FILES_DIR / name).resolve()
        try:
            body = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._reply(404, f"file error: {exc}\n", "text/plain")
            return
        self._reply(200, body, "text/plain")

    def _fetch(self, query: dict[str, list[str]]) -> None:
        url = query.get("url", [""])[0]
        if not url.startswith(("http://", "https://")):
            self._reply(400, "invalid url\n", "text/plain")
            return
        try:
            with urlopen(url, timeout=2) as response:
                body = response.read(2048)
        except Exception as exc:
            self._reply(502, f"fetch error: {exc}\n", "text/plain")
            return
        self._reply(200, body, "text/plain")

    def _command_marker(self, query: dict[str, list[str]]) -> None:
        value = query.get("cmd", [""])[0]
        marker = re.search(r"WAFLAB_CMD_[A-Z0-9]+", value, flags=re.IGNORECASE)
        separator = any(token in value for token in (";", "|", "$(", "&"))
        if marker is None or not separator:
            self._reply(400, "no safe command marker\n", "text/plain")
            return
        self._reply(
            200,
            f"SAFE_SHELL_EXEC:{marker.group(0).upper()}\n",
            "text/plain",
        )

    def _render_template(self, query: dict[str, list[str]]) -> None:
        value = query.get("tpl", [""])[0]
        patterns = ("{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}")
        if any(pattern in value for pattern in patterns):
            self._reply(200, "WAFLAB_SSTI_OK\n", "text/plain")
            return
        self._reply(200, f"rendered: {value}\n", "text/plain")

    def _mirror(self, query: dict[str, list[str]]) -> None:
        value = query.get("value", [""])[0]
        if not value:
            value = self.headers.get("X-Test") or ""
        if not value:
            cookie = self.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                key, separator, cookie_value = part.strip().partition("=")
                if separator and key == "probe":
                    value = cookie_value
                    break
        body = f"<html><body><div id='mirror'>{value}</div></body></html>"
        self._reply(200, body, "text/html")

    def _valid_multipart_upload(self, raw_body: bytes) -> bool:
        content_type = self.headers.get("Content-Type") or ""
        if not content_type.lower().startswith("multipart/form-data"):
            return False
        message = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: "
            + content_type.encode("latin-1", errors="replace")
            + b"\r\nMIME-Version: 1.0\r\n\r\n"
            + raw_body
        )
        if not message.is_multipart():
            return False
        for part in message.iter_parts():
            filename = part.get_filename() or ""
            content = part.get_payload(decode=True) or b""
            if filename and b"WAFLAB_UPLOAD_OK" in content:
                return True
        return False

    def _reply(self, status: int, body: str | bytes, content_type: str) -> None:
        encoded = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, fmt: str, *args) -> None:
        sys.stdout.write(
            "%s - - [%s] %s\n" % (self.address_string(), self.log_date_time_string(), fmt % args)
        )
        sys.stdout.flush()


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), LabHandler)
    print(f"READY host={HOST} port={PORT}", flush=True)
    server.serve_forever()

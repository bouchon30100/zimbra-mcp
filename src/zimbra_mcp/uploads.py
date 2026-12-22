"""Out-of-band file uploads, so that attachments do not go through the model."""

import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import BinaryIO
from urllib.parse import parse_qs, urlsplit

from zimbra_mcp.client import _attachment_opener

logger = logging.getLogger(__name__)

UPLOAD_TTL_SECONDS = 15 * 60
MAX_PENDING_UPLOADS = 10
_CHUNK = 64 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")


class UploadError(Exception):
    """An upload was refused. The message is safe to show to the sender."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Upload:
    """A file announced by the model, then received outside of the conversation."""

    upload_id: str
    token: str
    expires_at: float
    filename: str = ""
    mime_type: str = ""
    size: int | None = None
    sha256: str = ""
    content: bytes | None = None
    receiving: bool = False


class UploadStore:
    """Keep uploads in memory until they are sent or expire."""

    def __init__(
        self,
        max_bytes: int,
        ttl: float = UPLOAD_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_bytes = max_bytes
        self.ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._uploads: dict[str, Upload] = {}

    def create(
        self, filename: str = "", mime_type: str = "", size: int | None = None, sha256: str = "",
    ) -> Upload:
        """Reserve an upload. The token allows the deposit only, the ID allows the sending only."""
        sha256 = sha256.strip().lower()
        if sha256 and not _SHA256.fullmatch(sha256):
            raise UploadError(400, "sha256 must be 64 hexadecimal characters")
        if size is not None and size <= 0:
            raise UploadError(400, "size must be > 0")
        if size is not None and size > self.max_bytes:
            raise UploadError(413, f"file too large, the limit is {self.max_bytes} bytes")

        self.purge()
        with self._lock:
            if len(self._uploads) >= MAX_PENDING_UPLOADS:
                raise UploadError(429, "too many uploads in progress, try again in a few minutes")
            upload = Upload(
                upload_id=secrets.token_urlsafe(16),
                token=secrets.token_urlsafe(32),
                expires_at=self._clock() + self.ttl,
                filename=filename,
                mime_type=mime_type,
                size=size,
                sha256=sha256,
            )
            self._uploads[upload.upload_id] = upload
            return upload

    def find(self, token: str) -> Upload:
        """Return the upload a deposit URL points to."""
        self.purge()
        with self._lock:
            for upload in self._uploads.values():
                if hmac.compare_digest(upload.token.encode(), token.encode()):
                    return upload
        raise UploadError(404, "unknown or expired link")

    def receive(self, token: str, read: Callable[[], bytes], filename: str = "") -> Upload:
        """Store the content of an upload, once. A failed attempt can be retried."""
        upload = self.find(token)
        with self._lock:
            if upload.content is not None or upload.receiving:
                raise UploadError(409, "this link has already been used")
            upload.receiving = True
        try:
            content = read()
            self._check(upload, content)
            with self._lock:
                upload.content = content
                upload.size = len(content)
                upload.sha256 = hashlib.sha256(content).hexdigest()
                upload.filename = upload.filename or filename
            return upload
        finally:
            with self._lock:
                upload.receiving = False

    def _check(self, upload: Upload, content: bytes) -> None:
        if not content:
            raise UploadError(400, "file is empty")
        if len(content) > self.max_bytes:
            raise UploadError(413, f"file too large, the limit is {self.max_bytes} bytes")
        if upload.size is not None and len(content) != upload.size:
            raise UploadError(422, f"received {len(content)} bytes, expected {upload.size}")
        if upload.sha256 and hashlib.sha256(content).hexdigest() != upload.sha256:
            raise UploadError(422, "sha256 mismatch, the file was altered")

    def get(self, upload_id: str) -> Upload:
        """Return a received upload, ready to be attached."""
        self.purge()
        with self._lock:
            upload = self._uploads.get(upload_id)
        if upload is None:
            raise UploadError(404, "unknown or expired upload_id")
        if upload.content is None:
            raise UploadError(409, "the file has not been received yet")
        return upload

    def discard(self, upload_id: str) -> None:
        """Forget an upload and its content."""
        with self._lock:
            self._uploads.pop(upload_id, None)

    def purge(self) -> None:
        """Forget the expired uploads."""
        now = self._clock()
        with self._lock:
            for upload_id in [k for k, u in self._uploads.items() if u.expires_at <= now]:
                del self._uploads[upload_id]


def _read_exactly(stream: BinaryIO, length: int) -> bytes:
    parts = []
    while length:
        part = stream.read(min(length, _CHUNK))
        if not part:
            raise UploadError(400, "the upload was interrupted")
        parts.append(part)
        length -= len(part)
    return b"".join(parts)


def _read_chunked(stream: BinaryIO, max_bytes: int) -> bytes:
    parts = []
    total = 0
    while True:
        try:
            length = int(stream.readline(1024).split(b";")[0].strip(), 16)
        except ValueError:
            raise UploadError(400, "invalid chunked body")
        if length < 0:
            raise UploadError(400, "invalid chunked body")
        if length == 0:
            return b"".join(parts)
        total += length
        if total > max_bytes:
            raise UploadError(413, f"file too large, the limit is {max_bytes} bytes")
        parts.append(_read_exactly(stream, length))
        stream.readline(8)


_PAGE = """<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Joindre un fichier</title>
<style nonce="{nonce}">
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
body {{ max-width: 28rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5; }}
input, button {{ font: inherit; width: 100%; box-sizing: border-box; margin-top: 1rem; padding: .7rem; }}
</style></head><body>
<h1>Joindre un fichier</h1>
<p>{label}Taille maximale : {limit} Mo. Le lien ne sert qu'une fois.</p>
<form id="form"><input type="file" id="file" aria-label="Fichier" required>
<button id="send">Envoyer</button></form>
<p id="status" role="status"></p>
<script nonce="{nonce}">
const form = document.getElementById("form");
const status = document.getElementById("status");
form.addEventListener("submit", async (event) => {{
  event.preventDefault();
  const file = document.getElementById("file").files[0];
  const button = document.getElementById("send");
  if (file.size > {max_bytes}) {{ status.textContent = "Fichier trop volumineux."; return; }}
  button.disabled = true;
  status.textContent = "Envoi en cours...";
  try {{
    const url = location.pathname + "?name=" + encodeURIComponent(file.name);
    const response = await fetch(url, {{ method: "PUT", body: file }});
    const result = await response.json();
    if (!response.ok) throw new Error(result.error);
    form.hidden = true;
    status.textContent = "Fichier reçu. Revenez à la conversation pour terminer l'envoi du mail.";
  }} catch (error) {{
    button.disabled = false;
    status.textContent = "Échec : " + error.message;
  }}
}});
</script></body></html>
"""


class _UploadHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "zimbra-mcp"
    sys_version = ""
    timeout = 60
    store: UploadStore

    def log_message(self, format: str, *args: object) -> None:
        """Log nothing: the request path contains the upload token."""

    def _reply(self, status: int, body: bytes, content_type: str, csp: str = "default-src 'none'") -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Robots-Tag", "noindex")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _reply_json(self, status: int, data: dict[str, object]) -> None:
        self._reply(status, json.dumps(data).encode(), "application/json")

    def _token(self) -> str:
        return urlsplit(self.path).path.rstrip("/").rsplit("/", 1)[-1]

    def do_GET(self) -> None:
        try:
            upload = self.store.find(self._token())
        except UploadError as e:
            self._reply_json(e.status, {"error": str(e)})
            return
        nonce = secrets.token_urlsafe(16)
        page = _PAGE.format(
            nonce=nonce,
            label=f"Fichier attendu : {html.escape(upload.filename)}. " if upload.filename else "",
            limit=self.store.max_bytes // (1024 * 1024),
            max_bytes=self.store.max_bytes,
        )
        csp = (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        self._reply(200, page.encode(), "text/html; charset=utf-8", csp)

    def do_PUT(self) -> None:
        name = parse_qs(urlsplit(self.path).query).get("name", [""])[0]
        try:
            upload = self.store.receive(self._token(), self._read_body, name)
        except UploadError as e:
            self._reply_json(e.status, {"error": str(e)})
            return
        except OSError:
            self.close_connection = True
            return
        self._reply_json(200, {
            "received": True, "filename": upload.filename, "size": upload.size, "sha256": upload.sha256,
        })

    do_POST = do_PUT

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            return _read_chunked(self.rfile, self.store.max_bytes)
        raw = self.headers.get("Content-Length", "")
        if not raw.isdecimal():
            raise UploadError(411, "Content-Length required")
        length = int(raw)
        if length > self.store.max_bytes:
            raise UploadError(413, f"file too large, the limit is {self.store.max_bytes} bytes")
        return _read_exactly(self.rfile, length)


class UploadServer(ThreadingHTTPServer):
    """HTTP server receiving the uploads. It can neither return a file nor send an email."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, store: UploadStore, port: int, host: str = "0.0.0.0") -> None:
        self.store = store
        super().__init__((host, port), type("Handler", (_UploadHandler,), {"store": store}))

    def start(self) -> None:
        """Serve in the background."""
        threading.Thread(target=self.serve_forever, name="zimbra-uploads", daemon=True).start()

    def service_actions(self) -> None:
        self.store.purge()

    def handle_error(self, request: object, client_address: object) -> None:
        logger.warning("Upload request failed")


def download_host_file(url: str, allowed_hosts: tuple[str, ...], max_bytes: int, timeout: int) -> bytes:
    """Download a file that the chat application provides by URL.

    Only HTTPS URLs on the allowed hosts and their subdomains are fetched, without redirects.
    """
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        raise UploadError(400, "invalid download_url")
    allowed = any(host == h or host.endswith(f".{h}") for h in allowed_hosts)
    if parts.scheme != "https" or port not in (None, 443) or parts.username or not allowed:
        raise UploadError(403, f"download_url refused, host not allowed: {host or 'none'}")
    try:
        with _attachment_opener.open(url, timeout=timeout) as response:
            return response.read(max_bytes + 1)
    except Exception as e:
        raise UploadError(502, f"download failed ({type(e).__name__})")

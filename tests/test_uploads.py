"""Tests for the out-of-band uploads."""

import hashlib
import http.client
import io
import json
from unittest.mock import MagicMock, patch

import pytest

from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.server import start_uploads
from zimbra_mcp.uploads import (
    MAX_PENDING_UPLOADS,
    UploadError,
    UploadServer,
    UploadStore,
    _read_chunked,
    download_host_file,
)

DATA = bytes(range(256)) * 4


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


class TestUploadStore:
    def test_receive_then_get(self):
        store = UploadStore(2000)
        upload = store.create("a.pdf")
        store.receive(upload.token, lambda: DATA, "other.pdf")
        got = store.get(upload.upload_id)
        assert (got.content, got.filename, got.size) == (DATA, "a.pdf", len(DATA))
        assert got.sha256 == hashlib.sha256(DATA).hexdigest()

    def test_sender_names_the_file_when_not_given(self):
        store = UploadStore(2000)
        upload = store.create()
        assert store.receive(upload.token, lambda: DATA, "b.pdf").filename == "b.pdf"

    def test_token_and_id_are_not_interchangeable(self):
        store = UploadStore(2000)
        upload = store.create()
        for call in (lambda: store.find(upload.upload_id), lambda: store.get(upload.token)):
            with pytest.raises(UploadError) as e:
                call()
            assert e.value.status == 404

    def test_single_use(self):
        store = UploadStore(2000)
        upload = store.create()
        store.receive(upload.token, lambda: DATA)
        with pytest.raises(UploadError, match="already"):
            store.receive(upload.token, lambda: b"evil")
        assert store.get(upload.upload_id).content == DATA

    def test_concurrent_deposit_is_refused(self):
        store = UploadStore(2000)
        upload = store.create()

        def read():
            with pytest.raises(UploadError, match="already"):
                store.receive(upload.token, lambda: b"evil")
            return DATA

        assert store.receive(upload.token, read).content == DATA

    @pytest.mark.parametrize("kwargs, content, status", [
        ({}, b"", 400),
        ({}, b"x" * 2001, 413),
        ({"size": 3}, b"four", 422),
        ({"sha256": "0" * 64}, DATA, 422),
    ])
    def test_refused_content_can_be_retried(self, kwargs, content, status):
        store = UploadStore(2000)
        upload = store.create(**kwargs)
        with pytest.raises(UploadError) as e:
            store.receive(upload.token, lambda: content)
        assert e.value.status == status
        assert upload.content is None and not upload.receiving

    def test_matching_digest(self):
        store = UploadStore(2000)
        upload = store.create(size=len(DATA), sha256=hashlib.sha256(DATA).hexdigest().upper())
        store.receive(upload.token, lambda: DATA)
        assert store.get(upload.upload_id).content == DATA

    @pytest.mark.parametrize("kwargs", [{"size": 0}, {"size": 2001}, {"sha256": "abc"}])
    def test_invalid_announcement(self, kwargs):
        with pytest.raises(UploadError):
            UploadStore(2000).create(**kwargs)

    def test_expiry_and_limit(self):
        clock = Clock()
        store = UploadStore(2000, ttl=10, clock=clock)
        uploads = [store.create() for _ in range(MAX_PENDING_UPLOADS)]
        store.receive(uploads[0].token, lambda: DATA)
        with pytest.raises(UploadError, match="too many"):
            store.create()
        clock.now = 10
        with pytest.raises(UploadError, match="expired"):
            store.get(uploads[0].upload_id)
        store.create()

    def test_not_received_yet(self):
        store = UploadStore(2000)
        with pytest.raises(UploadError, match="not been received"):
            store.get(store.create().upload_id)


class TestReadChunked:
    def test_valid(self):
        assert _read_chunked(io.BytesIO(b"3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n"), 5) == b"abcde"

    @pytest.mark.parametrize("raw, status", [
        (b"zz\r\n", 400), (b"-1\r\n", 400), (b"", 400), (b"5\r\nab", 400), (b"6\r\nabcdef\r\n0\r\n\r\n", 413),
    ])
    def test_invalid(self, raw, status):
        with pytest.raises(UploadError) as e:
            _read_chunked(io.BytesIO(raw), 5)
        assert e.value.status == status


class TestUploadServer:
    @pytest.fixture
    def server(self):
        server = UploadServer(UploadStore(2000), 0, host="127.0.0.1")
        server.start()
        yield server
        server.shutdown()
        server.server_close()

    def call(self, server, method, path, **kwargs):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        try:
            connection.request(method, path, **kwargs)
            response = connection.getresponse()
            return response, response.read()
        finally:
            connection.close()

    @pytest.mark.parametrize("method", ["PUT", "POST"])
    def test_deposit(self, server, method):
        upload = server.store.create()
        response, body = self.call(server, method, f"/{upload.token}?name=r%C3%A9sum%C3%A9.pdf", body=DATA)
        assert response.status == 200
        assert json.loads(body) == {
            "received": True, "filename": "résumé.pdf", "size": len(DATA),
            "sha256": hashlib.sha256(DATA).hexdigest(),
        }
        assert server.store.get(upload.upload_id).content == DATA

    def test_chunked_deposit(self, server):
        upload = server.store.create()
        response, _ = self.call(
            server, "PUT", f"/{upload.token}", body=iter([DATA[:100], DATA[100:]]), encode_chunked=True,
            headers={"Transfer-Encoding": "chunked"},
        )
        assert response.status == 200
        assert server.store.get(upload.upload_id).content == DATA

    def test_too_large_is_refused_before_reading(self, server):
        upload = server.store.create()
        response, _ = self.call(server, "PUT", f"/{upload.token}", headers={"Content-Length": "2001"})
        assert response.status == 413

    @pytest.mark.parametrize("method", ["GET", "PUT"])
    def test_unknown_link(self, server, method):
        response, _ = self.call(server, method, "/nope")
        assert response.status == 404

    def test_page_never_returns_the_file(self, server):
        upload = server.store.create("<b>.pdf")
        server.store.receive(upload.token, lambda: b"secret content")
        response, body = self.call(server, "GET", f"/{upload.token}")
        assert response.status == 200
        assert b"secret content" not in body and upload.upload_id.encode() not in body
        assert b"&lt;b&gt;.pdf" in body and b"<b>.pdf" not in body
        assert "nonce-" in response.getheader("Content-Security-Policy")

    def test_token_is_not_logged(self, server, capfd, caplog):
        upload = server.store.create()
        self.call(server, "PUT", f"/{upload.token}", body=DATA)
        assert upload.token not in capfd.readouterr().err + caplog.text


class TestDownloadHostFile:
    @pytest.mark.parametrize("url", [
        "http://files.oaiusercontent.com/a", "https://evil.test/a", "https://oaiusercontent.com.evil.test/a",
        "https://eviloaiusercontent.com/a", "https://127.0.0.1/a", "https://files.oaiusercontent.com:8443/a",
        "https://files.oaiusercontent.com@evil.test/a", "file:///etc/passwd", "https://[bad/a",
    ])
    def test_refused_url(self, url):
        with patch("zimbra_mcp.uploads._attachment_opener.open") as opened, pytest.raises(UploadError):
            download_host_file(url, ("oaiusercontent.com",), 10, 5)
        opened.assert_not_called()

    def test_allowed_url_is_capped(self):
        response = MagicMock()
        response.__enter__.return_value = io.BytesIO(b"x" * 50)
        with patch("zimbra_mcp.uploads._attachment_opener.open", return_value=response):
            content = download_host_file("https://files.oaiusercontent.com/a?sig=1", ("oaiusercontent.com",), 10, 5)
        assert len(content) == 11

    def test_error_does_not_leak_the_url(self):
        with patch("zimbra_mcp.uploads._attachment_opener.open", side_effect=OSError("sig=secret")):
            with pytest.raises(UploadError) as e:
                download_host_file("https://a.oaiusercontent.com/a?sig=secret", ("oaiusercontent.com",), 10, 5)
        assert "secret" not in str(e.value)


class TestStartUploads:
    def config(self, **kwargs):
        return ZimbraConfig(url="https://z.test/soap", user="u", password="p", **kwargs)

    @pytest.mark.parametrize("kwargs", [
        {"enable_send": True}, {"upload_public_url": "https://up.test/s"},
    ])
    def test_disabled_by_default(self, kwargs):
        assert start_uploads(self.config(**kwargs)) is None

    def test_busy_port_disables_uploads(self):
        config = self.config(enable_send=True, upload_public_url="https://up.test/s")
        with patch("zimbra_mcp.server.UploadServer", side_effect=OSError("in use")):
            assert start_uploads(config) is None

    @pytest.mark.parametrize("url", ["http://up.test/s", "ftp://up.test", "https://up.test/s?a=1", "up.test"])
    def test_invalid_public_url(self, url):
        with pytest.raises(ValueError, match="ZIMBRA_UPLOAD_PUBLIC_URL"):
            self.config(upload_public_url=url)

    def test_public_url_is_not_in_repr(self):
        assert "topsecret" not in repr(self.config(upload_public_url="https://up.test/topsecret/"))

    def test_from_env(self, monkeypatch):
        for name, value in {
            "URL": "https://z.test/soap", "USER": "u", "PASSWORD": "p", "MAX_UPLOAD_MB": "",
            "UPLOAD_PUBLIC_URL": "https://up.test/s/", "UPLOAD_PORT": "9000",
            "CHAT_FILE_HOSTS": "A.test, .b.test",
        }.items():
            monkeypatch.setenv(f"ZIMBRA_{name}", value)
        config = ZimbraConfig.from_env()
        assert config.max_upload_bytes == 5 * 1024 * 1024
        assert (config.upload_public_url, config.upload_port) == ("https://up.test/s", 9000)
        assert config.chat_file_hosts == ("a.test", "b.test")

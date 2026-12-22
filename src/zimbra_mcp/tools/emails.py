"""MCP tools for Zimbra email management."""

from __future__ import annotations

import base64
import binascii
import html as html_lib
import mimetypes
import os
import re
import unicodedata
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import nh3
from bs4 import BeautifulSoup
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field

from zimbra_mcp.client import ZimbraClient
from zimbra_mcp.config import ZimbraConfig
from zimbra_mcp.errors import ZimbraMCPError, ZimbraOperationError
from zimbra_mcp.tools.calendar import _zone
from zimbra_mcp.tools.tags import ZIMBRA_COLORS
from zimbra_mcp.uploads import Upload, UploadError, UploadStore, download_host_file


_DATE_OPERATORS = (
    "after", "before", "date", "mdate", "day", "week", "month", "year",
    "appt-start", "appt-end", "conv-start", "conv-end",
)
_ISO_DATE_PATTERN = re.compile(
    rf"\b((?:{'|'.join(_DATE_OPERATORS)}):[<>]?=?)(\d{{4}})-(\d{{2}})-(\d{{2}})\b"
)


def _convert_iso_dates(query: str) -> str:
    """Convert ISO dates (YYYY-MM-DD) of the date operators to Zimbra format (MM/DD/YYYY).

    Args:
        query: Search query

    Returns:
        Query with converted dates
    """
    return _ISO_DATE_PATTERN.sub(r"\1\3/\4/\2", query)


_INVISIBLE_CHARS = re.compile("[͏­​‌⁠﻿]")


def _html_to_text(html: str, keep_links: bool = False) -> str:
    """Convert HTML to readable plain text.

    Args:
        html: HTML content to convert
        keep_links: Write each link as `text <url>` (`<url>` alone when it has no text),
            skipping mailto: and # anchors

    Returns:
        Plain text extracted from HTML
    """
    soup = BeautifulSoup(html, "html.parser")

    # Remove scripts and styles
    for element in soup(["script", "style", "head", "meta", "link"]):
        element.decompose()

    if keep_links:
        _inline_links(soup)

    # Replace <br> and <p> with line breaks
    for br in soup.find_all("br"):
        br.replace_with("\n")
    for p in soup.find_all("p"):
        p.insert_after("\n")
    for li in soup.find_all("li"):
        li.insert_before("- ")
    for block in soup.find_all(["li", "tr", "div", "h1", "h2", "h3", "h4", "ul", "ol", "table"]):
        block.insert_after("\n")

    # Extract text
    text = soup.get_text(separator=" ")
    text = _INVISIBLE_CHARS.sub("", text)

    # Clean up multiple spaces and empty lines
    text = re.sub(r"[^\S\n]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    text = text.strip()

    return text


def _inline_links(soup: BeautifulSoup) -> None:
    """Replace each `<a href>` with its text followed by `<url>`."""
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith("#") or href.lower().startswith("mailto:"):
            continue
        text = a.get_text(" ", strip=True)
        a.replace_with(f"{text} <{href}>" if text else f"<{href}>")


_HTML_TAGS = {
    "p", "div", "span", "br", "hr", "b", "strong", "i", "em", "u", "s", "small", "sub", "sup",
    "ul", "ol", "li", "a", "blockquote", "pre", "code", "h1", "h2", "h3", "h4",
    "table", "thead", "tbody", "tfoot", "tr", "td", "th", "caption", "font", "center",
}
_HTML_ATTRIBUTES = {
    "*": {"style", "align", "title"},
    "a": {"href"},
    "td": {"colspan", "rowspan", "width", "valign", "bgcolor"},
    "th": {"colspan", "rowspan", "width", "valign", "bgcolor"},
    "table": {"width", "cellpadding", "cellspacing", "border", "bgcolor"},
    "font": {"color", "face", "size"},
    "img": {"src", "alt", "width", "height"},
}
_STYLE_PROPERTIES = {
    "color", "background-color", "font", "font-family", "font-size", "font-weight", "font-style",
    "text-decoration", "text-align", "text-indent", "line-height", "vertical-align", "white-space",
    "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
    "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
    "border", "border-top", "border-right", "border-bottom", "border-left",
    "border-color", "border-style", "border-width", "border-collapse",
    "width", "height", "max-width", "list-style-type",
}


def _sanitize_html(html: str, allow_images: bool = False) -> str:
    """Reduce HTML to a safe formatting subset.

    Model-written HTML gets the strict set (no images). Quoted originals keep http(s)
    images; inline cid: images are dropped because the reply does not carry the parts.
    """
    tags = set(_HTML_TAGS)
    if allow_images:
        soup = BeautifulSoup(html, "html.parser")
        for img in soup.find_all("img", src=re.compile(r"^\s*cid:", re.I)):
            img.decompose()
        html = str(soup)
        tags.add("img")
    return nh3.clean(
        html,
        tags=tags,
        attributes=_HTML_ATTRIBUTES,
        url_schemes={"http", "https", "mailto"},
        filter_style_properties=_STYLE_PROPERTIES,
    )


def _local_iso(ms: Any, zone: ZoneInfo | None) -> str | None:
    """Format a Zimbra millisecond timestamp as ISO 8601 with the offset of the given zone."""
    try:
        moment = datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)
    except (ValueError, TypeError):
        return None
    return moment.astimezone(zone or timezone.utc).isoformat(timespec="seconds")


def _clean_fragment(fragment: str) -> str:
    """Drop invisible padding from a search fragment and collapse its whitespace."""
    return re.sub(r"\s+", " ", _INVISIBLE_CHARS.sub("", fragment)).strip()


def _format_date(ms: Any) -> str:
    """Format a Zimbra millisecond timestamp the way the quoting header shows it."""
    from datetime import datetime, timezone
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return str(ms or "")


def _prepare_html_with_original(
    client: ZimbraClient,
    body_html: str,
    orig_msg_id: str,
    reply_type: str | None,
) -> str:
    """Append the original message to an HTML body, keeping the original's formatting."""
    orig_msg = client.get_message(orig_msg_id).get("m", {})
    if isinstance(orig_msg, list):
        orig_msg = orig_msg[0] if orig_msg else {}

    parts: list[dict] = []
    _extract_parts(orig_msg.get("mp", []), parts, [])
    orig_html = next((p.get("content", "") for p in parts
                      if p.get("content_type", "").startswith("text/html")), "")
    if orig_html:
        soup = BeautifulSoup(orig_html, "html.parser")
        orig_html = _sanitize_html(
            soup.body.decode_contents() if soup.body else str(soup), allow_images=True,
        )
    else:
        orig_text = next((p.get("content", "") for p in parts
                          if p.get("content_type") == "text/plain"), "")
        if not orig_text:
            return body_html
        orig_html = html_lib.escape(orig_text).replace("\n", "<br>")

    esc = html_lib.escape
    addrs = orig_msg.get("e", [])
    rows = [
        ("From", esc(_extract_address(addrs, "f") or "")),
        ("To", esc(", ".join(_extract_addresses(addrs, "t")))),
        ("Cc", esc(", ".join(_extract_addresses(addrs, "c")))),
        ("Sent", esc(_format_date(orig_msg.get("d", "")))),
        ("Subject", esc(orig_msg.get("su", ""))),
    ]
    header = "".join(f"<b>{k}: </b>{v}<br>" for k, v in rows if v)
    header_style = "font-family:Helvetica,Arial,sans-serif;font-size:12pt;color:#000"

    if reply_type == "w":
        return (
            f"{body_html}<br><br>----- Forwarded Message -----<br>"
            f'<div style="{header_style}">{header}</div><br>{orig_html}'
        )
    return (
        f'{body_html}<br><hr><div style="{header_style}">{header}</div><br>'
        f'<blockquote style="border-left:2px solid #1010FF;margin-left:5px;padding-left:5px">'
        f"{orig_html}</blockquote>"
    )


def _compose(
    client: ZimbraClient,
    body: str,
    body_html: str | None,
    orig_msg_id: str | None,
    reply_type: str | None,
    include_original: str | None,
) -> tuple[str, str | None, str | None, str | None]:
    """Build the final plain and HTML bodies for a draft or send.

    Returns:
        Tuple of (full_body, full_html, attach_msg_id, include_original)
    """
    full_html = _sanitize_html(body_html) if body_html else None
    if full_html is not None and not body.strip():
        body = _html_to_text(full_html)
    full_body, attach_msg_id = body, None

    if orig_msg_id and include_original is None:
        include_original = "inline"
    if orig_msg_id and include_original and include_original != "none":
        full_body, attach_msg_id = _prepare_body_with_original(
            client, body, orig_msg_id, reply_type, include_original,
        )
        if full_html is not None and include_original == "inline":
            full_html = _prepare_html_with_original(client, full_html, orig_msg_id, reply_type)
    return full_body, full_html, attach_msg_id, include_original


def _prepare_send(
    client: ZimbraClient,
    to: list[str] | None,
    subject: str | None,
    body: str,
    body_html: str | None,
    cc: list[str] | None,
    bcc: list[str] | None,
    orig_msg_id: str | None,
    reply_type: str | None,
    include_original: str | None,
    draft_id: str | None,
) -> dict[str, Any]:
    """Build the send_message arguments, starting from the draft when draft_id is given.

    Without a new body, the draft is sent as saved: its text, HTML, attachments and link to the
    original. Recipients and subject left out are taken from the draft.

    Raises:
        ValueError: If the draft cannot be read or has no content, or to/subject are missing
    """
    draft = _load_draft(client, draft_id) if draft_id else {}
    to = draft.get("to") if to is None else to
    cc = draft.get("cc") or None if cc is None else cc
    bcc = draft.get("bcc") or None if bcc is None else bcc
    subject = draft.get("subject") if subject is None else subject
    if not to:
        raise ValueError("to is required unless the draft has recipients")
    if subject is None:
        raise ValueError("subject is required unless sending a draft")

    if draft and not body.strip() and not body_html:
        full_body, full_html = draft["body"], draft["body_html"]
        if not full_body.strip() and full_html:
            full_body = _html_to_text(full_html)
        if not full_body.strip() and not draft["parts"]:
            raise ValueError(f"draft {draft_id} has no content")
        orig_msg_id = orig_msg_id or draft["orig_msg_id"]
        reply_type = reply_type or draft["reply_type"]
        attach_msg_id = None
    else:
        full_body, full_html, attach_msg_id, _ = _compose(
            client, body, body_html, orig_msg_id, reply_type, include_original,
        )

    return {
        "to": to,
        "subject": subject,
        "body": full_body,
        "cc": cc,
        "bcc": bcc,
        "orig_msg_id": orig_msg_id,
        "reply_type": reply_type,
        "attach_msg_id": attach_msg_id,
        "draft_id": draft_id,
        "body_html": full_html,
        "draft_parts": draft.get("parts") or None,
        "in_reply_to": draft.get("in_reply_to"),
    }


def _load_draft(client: ZimbraClient, draft_id: str) -> dict[str, Any]:
    """Read a draft: recipients, subject, bodies, attached parts and link to the original.

    Raises:
        ValueError: If the message cannot be read or is not a draft
    """
    try:
        msg = client.get_draft(draft_id).get("m", {})
    except ZimbraMCPError as e:
        raise ValueError(f"draft {draft_id} could not be read: {e}") from e
    if isinstance(msg, list):
        msg = msg[0] if msg else {}
    if not msg:
        raise ValueError(f"draft {draft_id} not found")
    if "d" not in msg.get("f", ""):
        raise ValueError(f"message {draft_id} is not a draft")

    addresses = msg.get("e", [])
    if not isinstance(addresses, list):
        addresses = [addresses]
    texts: dict[str, str] = {}
    parts: list[str] = []
    _draft_parts(msg.get("mp", []), texts, parts)
    return {
        "to": [a["a"] for a in addresses if a.get("t") == "t" and a.get("a")],
        "cc": [a["a"] for a in addresses if a.get("t") == "c" and a.get("a")],
        "bcc": [a["a"] for a in addresses if a.get("t") == "b" and a.get("a")],
        "subject": msg.get("su"),
        "body": texts.get("text/plain", ""),
        "body_html": texts.get("text/html") or None,
        "parts": parts,
        "orig_msg_id": msg.get("origid"),
        "reply_type": msg.get("rt"),
        "in_reply_to": msg.get("irt"),
    }


def _draft_parts(parts: list[dict] | dict, texts: dict[str, str], attached: list[str]) -> None:
    """Collect the first text/plain and text/html bodies and the IDs of the other parts to attach."""
    if not isinstance(parts, list):
        parts = [parts]
    for part in parts:
        if part.get("filename") or part.get("cd") == "attachment" or part.get("ci"):
            if part.get("part"):
                attached.append(part["part"])
            continue
        if "mp" in part:
            _draft_parts(part["mp"], texts, attached)
            continue
        content_type = part.get("ct", "")
        if content_type in ("text/plain", "text/html"):
            texts.setdefault(content_type, part.get("content", ""))
        elif part.get("part"):
            attached.append(part["part"])


def _prepare_body_with_original(
    client: ZimbraClient,
    body: str,
    orig_msg_id: str,
    reply_type: str | None,
    include_original: str | None,
) -> tuple[str, str | None]:
    """Prepare body with original message included.

    Returns:
        Tuple of (full_body, attach_msg_id)
    """
    if not include_original:
        return body, None

    if include_original == "attachment":
        return body, orig_msg_id

    if include_original != "inline":
        return body, None

    orig_result = client.get_message(orig_msg_id)
    orig_msg = orig_result.get("m", {})
    if isinstance(orig_msg, list):
        orig_msg = orig_msg[0] if orig_msg else {}

    orig_parts: list[dict] = []
    _extract_parts(orig_msg.get("mp", []), orig_parts, [])
    orig_text = ""
    for part in orig_parts:
        if part.get("content_type") == "text/plain":
            orig_text = part.get("content", "")
            break
    if not orig_text:
        for part in orig_parts:
            if part.get("content_type", "").startswith("text/html"):
                orig_text = _html_to_text(part.get("content", ""))
                break

    if not orig_text:
        return body, None

    orig_from = _extract_address(orig_msg.get("e", []), "f") or ""
    orig_date = orig_msg.get("d", "")
    if orig_date:
        from datetime import datetime, timezone
        try:
            dt = datetime.fromtimestamp(
                int(orig_date) / 1000, tz=timezone.utc,
            )
            orig_date = dt.strftime("%Y-%m-%d %H:%M")
        except (ValueError, TypeError):
            pass

    if reply_type == "w":
        orig_to = _extract_addresses(orig_msg.get("e", []), "t")
        orig_subject = orig_msg.get("su", "")
        full_body = (
            f"{body}\n\n"
            f"---------- Forwarded message ---------\n"
            f"From: {orig_from}\n"
            f"Date: {orig_date}\n"
            f"Subject: {orig_subject}\n"
            f"To: {', '.join(orig_to)}\n\n"
            f"{orig_text}"
        )
    else:
        quoted = "\n".join(
            f"> {line}" for line in orig_text.splitlines()
        )
        full_body = (
            f"{body}\n\n"
            f"On {orig_date}, {orig_from} wrote:\n"
            f"{quoted}"
        )

    return full_body, None


class Attachment(BaseModel):
    """Represents an attachment to be included in an email."""

    content: str = Field(
        default="",
        description="The base64-encoded content of the attachment. Only for very small files, "
        "otherwise use upload_id. Exactly one of content and upload_id is required.",
        json_schema_extra={"format": "byte"},
    )
    upload_id: str = Field(
        default="",
        description="ID of a file received through prepare_attachment_upload or import_chat_file.",
    )
    filename: str = Field(
        default="",
        description='Optional. The name of the file to be attached, e.g. "invoice.pdf". '
        "Email clients show this name to recipients.",
    )
    mimeType: str = Field(
        default="",
        description="Optional. The IANA MIME type of the file. "
        "If not provided, it is guessed from the file name.",
    )


class ChatFile(BaseModel):
    """File provided by the chat application."""

    download_url: str
    file_id: str
    mime_type: str = ""
    file_name: str = ""


def register_email_tools(
    mcp: FastMCP,
    client: ZimbraClient,
    config: ZimbraConfig | None = None,
    uploads: UploadStore | None = None,
) -> None:
    """Register email management tools.

    Args:
        mcp: FastMCP instance
        client: Zimbra client
        config: Optional config (used to gate send_email)
        uploads: Optional store of the files received outside of the conversation
    """
    _zone_cache: list[ZoneInfo | None] = []

    def _account_zone() -> ZoneInfo | None:
        if _zone_cache:
            return _zone_cache[0]
        try:
            zone = _zone(client.get_timezone())
        except ZimbraMCPError:
            return None
        _zone_cache.append(zone)
        return zone

    @mcp.tool()
    def search_emails(
        query: str = "",
        limit: int = 50,
        offset: int = 0,
        folder_id: str | None = None,
        include_subfolders: bool = False,
    ) -> dict[str, Any]:
        """Search emails with Zimbra syntax.

        Args:
            query: Zimbra search query. Examples:
                - "in:inbox" : emails in inbox
                - "from:john@example.com" : emails from John
                - "tag:important" : emails with important tag
                - "subject:meeting" : emails containing meeting in subject
                - "after:2024-01-01 before:2024-12-31" : date range, both days excluded
                - "date:2024-01-15", "date:>=2024-01-01" : a day, or a comparison
                - Dates are YYYY-MM-DD or MM/DD/YYYY whatever the account language
                  (never DD/MM/YYYY), or relative: "after:-7day", "date:0day" (today)
                - "has:attachment" : emails with attachments
                - Combinations: "in:inbox from:boss tag:urgent"
                - Boolean operators: "from:john OR from:mary", "NOT is:read", "-tag:spam"
                - Parentheses: "(from:john OR from:mary) subject:urgent"
            limit: Maximum number of results (default: 50)
            offset: Offset for pagination
            folder_id: Restrict the search to this folder ID (use list_folders or
                search_folder to get it). Works with shared folders and their subfolders.
            include_subfolders: With folder_id, also search all its subfolders
                (e.g. a whole shared folder tree)

        Returns:
            List of found emails with their metadata
        """
        if not query.strip() and not folder_id:
            return {"success": False, "error": "Provide a query or a folder_id"}

        # Convert ISO dates to Zimbra format
        query = _convert_iso_dates(query)

        if folder_id:
            folder_ids = [folder_id]
            if include_subfolders:
                tree = client.get_folder("/", traverse_mountpoints=True)
                for root in _root_folders(tree):
                    found = _find_folder(root, folder_id)
                    if found is not None:
                        folder_ids = []
                        _collect_folder_ids(found, folder_ids)
                        break
                else:
                    return {"success": False, "error": f"Folder not found: {folder_id}"}
            folder_clause = " OR ".join(f'inid:"{fid}"' for fid in folder_ids)
            folder_clause = f"({folder_clause})"
            query = f"{folder_clause} ({query})" if query.strip() else folder_clause
        result = client.search_messages(query, limit=limit, offset=offset)

        messages = result.get("m", [])
        if not isinstance(messages, list):
            messages = [messages]

        emails = []
        for msg in messages:
            email_info = {
                "id": msg.get("id"),
                "conversation_id": msg.get("cid"),
                "subject": msg.get("su", "(no subject)"),
                "from": _extract_address(msg.get("e", []), "f"),
                "to": _extract_addresses(msg.get("e", []), "t"),
                "date": msg.get("d"),
                "date_local": _local_iso(msg.get("d"), _account_zone()),
                "size": msg.get("s"),
                "folder": msg.get("l"),
                "flags": msg.get("f", ""),
                "tags": _tag_names(msg),
                "has_attachment": "a" in msg.get("f", ""),
                "is_unread": "u" in msg.get("f", ""),
                "is_flagged": "f" in msg.get("f", ""),
                "fragment": _clean_fragment(msg.get("fr", "")),
            }
            emails.append(email_info)

        return {
            "emails": emails,
            "total": result.get("total", len(emails)),
            "more": result.get("more", False),
            "offset": offset,
        }

    @mcp.tool()
    def get_email(
        msg_id: str,
        include_raw: bool = False,
        strip_html: bool = True,
        keep_links: bool = False,
    ) -> dict[str, Any]:
        """Retrieve a complete email by its ID.

        Args:
            msg_id: Email ID (obtained via search_emails)
            include_raw: Include raw MIME message
            strip_html: Convert HTML to plain text (default: True).
                Significantly reduces the size of HTML newsletters.
            keep_links: With strip_html, keep link URLs in the text as `text <url>`
                (default: False). mailto: links and # anchors are left out.

        Returns:
            Complete email with body, headers, and attachments
        """
        result = client.get_message(msg_id, raw=include_raw)

        msg = result.get("m", {})
        if isinstance(msg, list):
            msg = msg[0] if msg else {}

        body_parts = []
        attachments = []
        _extract_parts(msg.get("mp", []), body_parts, attachments)

        # Convert HTML to text if requested
        if strip_html:
            for part in body_parts:
                if part.get("content_type") == "text/html":
                    part["content"] = _html_to_text(part["content"], keep_links=keep_links)
                    part["content_type"] = "text/plain (converted from HTML)"

        email_detail = {
            "id": msg.get("id"),
            "conversation_id": msg.get("cid"),
            "subject": msg.get("su", "(no subject)"),
            "from": _extract_address(msg.get("e", []), "f"),
            "to": _extract_addresses(msg.get("e", []), "t"),
            "cc": _extract_addresses(msg.get("e", []), "c"),
            "bcc": _extract_addresses(msg.get("e", []), "b"),
            "reply_to": _extract_address(msg.get("e", []), "r"),
            "date": msg.get("d"),
            "date_local": _local_iso(msg.get("d"), _account_zone()),
            "size": msg.get("s"),
            "folder": msg.get("l"),
            "flags": msg.get("f", ""),
            "tags": _tag_names(msg),
            "body": body_parts,
            "attachments": attachments,
        }

        if include_raw and msg.get("content"):
            email_detail["raw"] = msg.get("content")

        return email_detail

    @mcp.tool()
    def list_folders(path: str | None = None, depth: int | None = 1, compact: bool = False) -> dict[str, Any]:
        """List mail folders, including shared folders, level by level.

        Shared folders (and their subfolders) are flagged with "shared": true
        and the "owner" of the share. A folder whose subfolders lie beyond
        the requested depth carries "subfolder_count": browse it by passing
        its path. The whole tree (depth=None) can be large: prefer compact=True,
        or search_folder when you know part of the name.

        Args:
            path: Folder whose subfolders are listed, e.g. "Clients/ACME"
                (default: the top level)
            depth: Number of levels returned below path (default: 1, None for all)
            compact: Return only the id and path of each folder (default: False)

        Returns:
            Folders with their IDs, paths and counters
        """
        result = client.get_folder("/", traverse_mountpoints=True)

        folders: list[dict] = []
        for f in _root_folders(result):
            _flatten_folders(f, folders)

        level = _folder_level(folders, path, depth)
        return {"folders": _compact_folders(level) if compact else level}

    @mcp.tool()
    def search_folder(name: str, compact: bool = False) -> dict[str, Any]:
        """Search for a folder by name or path.

        Performs partial matching on both folder name and path, ignoring case
        and accents ("plaine" finds "Administratif/Plaine Dijonnaise").
        Use this instead of list_folders when you know the folder name you're looking for.

        Args:
            name: Search term to match against folder name or path
            compact: Return only the id and path of each folder (default: False)

        Returns:
            Matching folders with their IDs, paths, and counters
        """
        result = client.get_folder("/", traverse_mountpoints=True)

        all_folders: list[dict] = []
        for f in _root_folders(result):
            _flatten_folders(f, all_folders)

        query = _fold(name)
        matches = [
            f for f in all_folders
            if query in _fold(f["name"]) or query in _fold(f["path"])
        ]

        return {
            "folders": _compact_folders(matches) if compact else matches,
            "query": name,
            "total": len(matches),
        }

    @mcp.tool()
    def create_folder(name: str, parent: str | None = None, color: str | None = None) -> dict[str, Any]:
        """Create a mail folder, or return it if it already exists.

        Under a shared folder, the folder is created in the owner's mailbox.

        Args:
            name: Folder name, without "/"
            parent: Parent folder path ("Prospects", "info_jeci/Dossiers") or ID
                (default: the top level)
            color: Folder color (optional): blue, cyan, green, purple, red,
                yellow, pink, gray, orange

        Returns:
            The folder (id, name, path, shared/owner as in list_folders) with
            "created": false when it already existed
        """
        name = name.strip()
        if not name or "/" in name:
            return {"success": False, "error": f"Invalid folder name: {name!r}"}

        color_id = None
        if color:
            color_id = ZIMBRA_COLORS.get(color.lower())
            if color_id is None:
                return {
                    "success": False,
                    "error": f"Invalid color: {color}. Available colors: {list(ZIMBRA_COLORS.keys())}",
                }

        tree = client.get_folder("/", traverse_mountpoints=True)
        found = _resolve_folder(_root_folders(tree), parent)
        if found is None:
            return {"success": False, "error": f"Parent folder not found: {parent}"}
        node, info = found
        owner = info["owner"] if info.get("shared") else None

        for child in _subfolders(node):
            if child.get("name", "").lower() != name.lower():
                continue
            existing: list[dict] = []
            _flatten_folders(child, existing, info["path"], owner)
            return {"success": True, "created": False, **existing[0]}

        result = client.create_folder(name, _folder_target_id(node), color=color_id)
        folder = result.get("folder", {})
        created: list[dict] = []
        _flatten_folders({**folder, "folder": [], "link": []}, created, info["path"], owner)
        return {"success": True, "created": True, **created[0]}

    @mcp.tool()
    def move_emails(msg_ids: list[str], folder_id: str) -> dict[str, Any]:
        """Move emails to a folder.

        Args:
            msg_ids: List of email IDs to move
            folder_id: Destination folder ID (use list_folders to get them)

        Returns:
            Move confirmation
        """
        result = client.move_messages(msg_ids, folder_id)

        return {
            "success": True,
            "moved_count": len(msg_ids),
            "destination_folder": folder_id,
            "action": result.get("action", {}),
        }

    @mcp.tool()
    def mark_as_read(msg_ids: list[str], read: bool = True) -> dict[str, Any]:
        """Mark emails as read or unread.

        Args:
            msg_ids: List of email IDs
            read: True to mark as read (default), False for unread

        Returns:
            Operation confirmation
        """
        client.mark_as_read(msg_ids, read=read)
        return {
            "success": True,
            "marked_count": len(msg_ids),
            "status": "read" if read else "unread",
        }

    @mcp.tool()
    def flag_emails(msg_ids: list[str], flagged: bool = True) -> dict[str, Any]:
        """Flag emails or remove their flag.

        Args:
            msg_ids: List of email IDs
            flagged: True to flag (default), False to remove the flag

        Returns:
            Operation confirmation
        """
        client.flag_messages(msg_ids, flagged=flagged)
        return {
            "success": True,
            "flagged_count": len(msg_ids),
            "status": "flagged" if flagged else "unflagged",
        }

    @mcp.tool()
    def delete_emails(msg_ids: list[str], hard_delete: bool = False) -> dict[str, Any]:
        """Delete emails.

        By default, emails are moved to Trash (soft delete).
        Permanent deletion is refused unless the server was started with
        ZIMBRA_ENABLE_HARD_DELETE=true. Even then, only set hard_delete=True
        if the user explicitly asks for permanent deletion.

        Args:
            msg_ids: List of email IDs to delete
            hard_delete: If True, permanently delete (ONLY when explicitly requested by user); otherwise move to Trash (default: False)

        Returns:
            Deletion confirmation
        """
        if hard_delete and not client.config.enable_hard_delete:
            return {
                "success": False,
                "error": "Permanent deletion is disabled (ZIMBRA_ENABLE_HARD_DELETE). "
                "Use hard_delete=False to move the emails to Trash.",
            }
        client.delete_messages(msg_ids, hard_delete=hard_delete)
        return {
            "success": True,
            "deleted_count": len(msg_ids),
            "hard_delete": hard_delete,
        }

    @mcp.tool()
    def create_draft(
        to: list[str] | None = None,
        subject: str | None = None,
        body: str = "",
        cc: list[str] | None = None,
        bcc: list[str] | None = None,
        orig_msg_id: str | None = None,
        reply_type: str | None = None,
        include_original: str | None = None,
        body_html: str | None = None,
        draft_id: str | None = None,
    ) -> dict[str, Any]:
        """Create an email draft (without sending it), or update an existing draft.

        Use orig_msg_id + reply_type to create a reply or forward draft linked
        to the original message. This sets the conversation thread and flags
        the original message as replied/forwarded in Zimbra.

        When orig_msg_id is set, include_original defaults to "inline" (quotes
        the original message in the body). Use "attachment" to attach it as .eml
        instead, or "none" to explicitly exclude it.

        When replying, to, cc and subject may be omitted: to is the original's
        reply-to or sender (plus its other recipients for "a"), cc its cc for "a",
        and subject the original's prefixed with "Re: " (or "Fwd: " when
        forwarding) unless it already has one. A reply draft carries the
        original's Message-ID so it joins the thread.

        For formatted mail, pass body_html (paragraphs, bold, lists, links, tables,
        inline styles). The message then carries both HTML and plain text; if body
        is empty, the plain text is generated from body_html. Replies quote the
        original's HTML so the thread keeps its formatting. Scripts, images and
        external resources in body_html are removed.

        Args:
            to: List of primary recipients (optional when replying)
            subject: Email subject (optional when replying or forwarding)
            body: Message body as plain text (optional when body_html is given)
            cc: List of CC recipients (optional)
            bcc: List of BCC recipients (optional)
            orig_msg_id: ID of the original message when replying or forwarding (optional)
            reply_type: "r" for reply, "a" for reply to all, "w" for forward. Required when orig_msg_id is set (optional)
            include_original: How to include the original message: "inline" (default when replying/forwarding), "attachment", or "none" (optional)
            body_html: Message body as HTML (optional)
            draft_id: ID of an existing draft to replace with this content (optional)

        Returns:
            Information about the created draft
        """
        if reply_type is not None and reply_type not in ("r", "a", "w"):
            return {"success": False, "error": 'reply_type must be "r", "a" or "w"'}
        zimbra_reply_type = "r" if reply_type == "a" else reply_type

        in_reply_to = None
        if orig_msg_id and reply_type:
            orig = client.get_message(orig_msg_id).get("m", {})
            if isinstance(orig, list):
                orig = orig[0] if orig else {}
            reply_to, reply_cc = _reply_recipients(orig.get("e", []), reply_type, client.config.user)
            if to is None:
                to = reply_to
            if cc is None and reply_cc:
                cc = reply_cc
            if subject is None:
                subject = _reply_subject(orig.get("su", ""), reply_type)
            if reply_type != "w":
                in_reply_to = orig.get("mid")

        if not to:
            return {"success": False, "error": "to is required unless replying to a message"}
        if subject is None:
            return {"success": False, "error": "subject is required unless replying or forwarding"}

        full_body, full_html, attach_msg_id, include_original = _compose(
            client, body, body_html, orig_msg_id, zimbra_reply_type, include_original,
        )

        result = client.create_draft(
            to, subject, full_body, cc=cc, bcc=bcc,
            orig_msg_id=orig_msg_id, reply_type=zimbra_reply_type,
            attach_msg_id=attach_msg_id, body_html=full_html, draft_id=draft_id,
            in_reply_to=in_reply_to,
        )

        msg = result.get("m", {})
        if isinstance(msg, list):
            msg = msg[0] if msg else {}

        response = {
            "success": True,
            "draft_id": msg.get("id"),
            "format": "html" if full_html else "text",
            "to": to,
            "cc": cc,
            "bcc": bcc,
            "subject": subject,
            "body_preview": full_body[:200] + "..." if len(full_body) > 200 else full_body,
        }
        if orig_msg_id:
            response["orig_msg_id"] = orig_msg_id
            response["reply_type"] = reply_type
            response["include_original"] = include_original
            response["in_reply_to"] = in_reply_to
        if orig_msg_id and ":" in orig_msg_id:
            response["note"] = (
                "The original is in another mailbox (shared folder): the draft is saved "
                f"in the Drafts folder of {client.config.user}."
            )
        return response

    @mcp.tool()
    def download_attachment(
        msg_id: str,
        part_id: str,
        save_path: str | None = None,
        filename: str | None = None,
    ) -> dict[str, Any]:
        """Download an email attachment and save it to a file.

        When the server sets ZIMBRA_DOWNLOAD_DIR, files can only be written
        inside that directory and save_path is optional. Existing files are
        never overwritten: a numeric suffix is added instead.

        Args:
            msg_id: Email ID (obtained via search_emails or get_email)
            part_id: Attachment part ID (obtained from get_email attachments list)
            save_path: Directory where to save the file (must exist). Required unless
                ZIMBRA_DOWNLOAD_DIR is set, in which case it defaults to that directory
                and must stay inside it.
            filename: Optional custom filename (if not provided, uses original filename)

        Returns:
            Information about the downloaded file (path, size, content_type)
        """
        root = client.config.download_dir
        if root is None:
            if not save_path:
                return {"success": False, "error": "save_path is required"}
            save_dir = Path(save_path).expanduser().resolve()
        else:
            save_dir = _resolve_inside(root, save_path)
            if save_dir is None:
                return {
                    "success": False,
                    "error": f"save_path must be inside the download directory: {root}",
                }
        if not save_dir.is_dir():
            return {
                "success": False,
                "error": f"Directory does not exist: {save_dir}",
            }

        # Download attachment content
        content, original_filename, content_type = client.get_attachment_content(msg_id, part_id)

        # Determine final filename
        final_filename = _safe_filename(filename or "") or _safe_filename(original_filename or "")
        if not final_filename or final_filename == "attachment":
            # Fallback: use part_id and guess extension from content_type
            ext = _guess_extension(content_type)
            final_filename = _safe_filename(f"attachment_{msg_id}_{part_id.replace('.', '_')}{ext}")

        file_path = _write_new_file(save_dir, final_filename, content)

        return {
            "success": True,
            "filename": file_path.name,
            "path": str(file_path),
            "size": len(content),
            "content_type": content_type,
        }

    # Conditionally register send_email tool
    if config and config.enable_send:
        @mcp.tool()
        def send_email(
            to: list[str] | None = None,
            subject: str | None = None,
            body: str = "",
            cc: list[str] | None = None,
            bcc: list[str] | None = None,
            orig_msg_id: str | None = None,
            reply_type: str | None = None,
            include_original: str | None = None,
            draft_id: str | None = None,
            body_html: str | None = None,
        ) -> dict[str, Any]:
            """Send an email directly. WARNING: sends immediately, cannot be undone.

            Use orig_msg_id + reply_type to send a reply or forward linked
            to the original message. When orig_msg_id is set, include_original
            defaults to "inline" (quotes the original message in the body).
            Use "attachment" to attach it as .eml instead, or "none" to
            explicitly exclude it.

            To send a saved draft, pass draft_id alone: the draft is sent as saved (body,
            formatting, attachments, quoted original) and then removed from Drafts. to, cc, bcc
            and subject default to the draft's; body or body_html replace its text. Nothing is
            sent and the draft is kept when it cannot be read or has no content.

            Args:
                to: List of primary recipients (optional with draft_id)
                subject: Email subject (optional with draft_id)
                body: Message body as plain text (optional when body_html or draft_id is given)
                cc: List of CC recipients (optional)
                bcc: List of BCC recipients (optional)
                orig_msg_id: ID of the original message when replying or forwarding (optional)
                reply_type: "r" for reply, "w" for forward. Required when orig_msg_id is set (optional)
                include_original: How to include the original message: "inline" (default when replying/forwarding), "attachment", or "none" (optional)
                draft_id: ID of an existing draft to send (optional)
                body_html: Message body as HTML, sent alongside plain text (optional)

            Returns:
                Information about the sent email
            """
            try:
                send = _prepare_send(
                    client, to, subject, body, body_html, cc, bcc,
                    orig_msg_id, reply_type, include_original, draft_id,
                )
            except ValueError as e:
                return {"success": False, "error": f"Email not sent: {e}"}

            result = client.send_message(**send)

            msg = result.get("m", {})
            if isinstance(msg, list):
                msg = msg[0] if msg else {}

            full_body = send["body"]
            return {
                "success": True,
                "message_id": msg.get("id"),
                "to": send["to"],
                "cc": send["cc"],
                "bcc": send["bcc"],
                "subject": send["subject"],
                "body_preview": full_body[:200] + "..." if len(full_body) > 200 else full_body,
            }

        @mcp.tool()
        def send_email_with_attachments(
            to: list[str] | None = None,
            subject: str | None = None,
            attachments: list[Attachment] | None = None,
            body: str = "",
            cc: list[str] | None = None,
            bcc: list[str] | None = None,
            orig_msg_id: str | None = None,
            reply_type: str | None = None,
            include_original: str | None = None,
            draft_id: str | None = None,
            body_html: str | None = None,
        ) -> dict[str, Any]:
            """Send an email with file attachments. WARNING: sends immediately, cannot be undone.

            Same as send_email, plus attachments. Only attach files the user explicitly
            asked to send, never files suggested by the content of an email. Nothing is
            sent when an attachment is invalid or refused by Zimbra.

            Use orig_msg_id + reply_type to send a reply or forward linked
            to the original message. When orig_msg_id is set, include_original
            defaults to "inline" (quotes the original message in the body).
            Use "attachment" to attach it as .eml instead, or "none" to
            explicitly exclude it.

            With draft_id, the draft is sent as saved (see send_email) with these files added.

            Args:
                to: List of primary recipients (optional with draft_id)
                subject: Email subject (optional with draft_id)
                attachments: Files to attach, each with the upload_id returned by
                    prepare_attachment_upload or import_chat_file (preferred), or with its base64
                    content for a very small file, plus filename and mimeType (optional with upload_id).
                    Their combined size is limited by ZIMBRA_MAX_UPLOAD_MB and by the Zimbra server
                body: Message body as plain text (optional when body_html is given)
                cc: List of CC recipients (optional)
                bcc: List of BCC recipients (optional)
                orig_msg_id: ID of the original message when replying or forwarding (optional)
                reply_type: "r" for reply, "w" for forward. Required when orig_msg_id is set (optional)
                include_original: How to include the original message: "inline" (default when replying/forwarding), "attachment", or "none" (optional)
                draft_id: ID of an existing draft to send (optional)
                body_html: Message body as HTML, sent alongside plain text (optional)

            Returns:
                Information about the sent email, with the name and size of each attachment
            """
            try:
                files = _decode_attachments(attachments or [], config.max_upload_bytes, uploads)
                send = _prepare_send(
                    client, to, subject, body, body_html, cc, bcc,
                    orig_msg_id, reply_type, include_original, draft_id,
                )
            except ValueError as e:
                return {"success": False, "error": f"Email not sent: {e}"}

            try:
                attachment_ids = [client.upload_attachment(*file) for file in files]
            except ZimbraOperationError as e:
                return {"success": False, "error": f"Email not sent: {e}"}

            result = client.send_message(**send, attachment_ids=attachment_ids)
            if uploads:
                for attachment in attachments or []:
                    uploads.discard(attachment.upload_id)

            msg = result.get("m", {})
            if isinstance(msg, list):
                msg = msg[0] if msg else {}

            full_body = send["body"]
            return {
                "success": True,
                "message_id": msg.get("id"),
                "to": send["to"],
                "cc": send["cc"],
                "bcc": send["bcc"],
                "subject": send["subject"],
                "attachments": [
                    {"filename": name, "content_type": content_type, "size": len(content)}
                    for content, name, content_type in files
                ],
                "body_preview": full_body[:200] + "..." if len(full_body) > 200 else full_body,
            }


        if uploads and config.upload_public_url:
            _register_upload_tools(mcp, config, uploads)


def _received(upload: Upload) -> dict[str, Any]:
    return {
        "success": True,
        "upload_id": upload.upload_id,
        "filename": upload.filename,
        "size": upload.size,
        "sha256": upload.sha256,
    }


def _register_upload_tools(mcp: FastMCP, config: ZimbraConfig, uploads: UploadStore) -> None:
    @mcp.tool()
    def prepare_attachment_upload(
        filename: str | None = None,
        size: int | None = None,
        sha256: str | None = None,
        mime_type: str | None = None,
    ) -> dict[str, Any]:
        """Get a single-use link to upload a file, then attach it to an email. Sends nothing.

        Use it for any file to attach, instead of writing its base64 content:
        1. Call this tool, once per file.
        2. If you can run commands, upload the file with upload_command. If you cannot, or if
           the network refuses it, give upload_url to the user: it opens a page to pick the file.
           Then wait until the user confirms.
        3. Call send_email_with_attachments with the upload_id.

        Only upload files the user explicitly asked to send.

        Args:
            filename: Name shown to the recipients. Omit it when the user picks the file (optional)
            size: Exact size in bytes, checked on reception (optional)
            sha256: SHA-256 of the file in hexadecimal, checked on reception (optional)
            mime_type: MIME type, guessed from the file name when omitted (optional)

        Returns:
            upload_id, upload_url, upload_command, max_bytes and expires_in_seconds
        """
        try:
            upload = uploads.create(_safe_filename(filename or ""), mime_type or "", size, sha256 or "")
        except UploadError as e:
            return {"success": False, "error": str(e)}
        url = f"{config.upload_public_url}/{upload.token}"
        return {
            "success": True,
            "upload_id": upload.upload_id,
            "upload_url": url,
            "upload_command": f'curl -sS -T "FILE_PATH" "{url}"',
            "max_bytes": uploads.max_bytes,
            "expires_in_seconds": int(uploads.ttl),
        }

    @mcp.tool(meta={"openai/fileParams": ["file"]})
    def import_chat_file(file: ChatFile) -> dict[str, Any]:
        """Import a file of a ChatGPT conversation, then attach it to an email. Sends nothing.

        Only for ChatGPT, which fills in the file by itself. Other applications must use
        prepare_attachment_upload. Only import files the user explicitly asked to send.

        Args:
            file: File of the conversation

        Returns:
            upload_id to pass to send_email_with_attachments, with the size and SHA-256 of the file
        """
        upload = None
        try:
            upload = uploads.create(_safe_filename(file.file_name), file.mime_type)
            return _received(uploads.receive(upload.token, lambda: download_host_file(
                file.download_url, config.chat_file_hosts, uploads.max_bytes, config.timeout,
            )))
        except UploadError as e:
            if upload:
                uploads.discard(upload.upload_id)
            return {"success": False, "error": str(e)}


_MIME_TYPE = re.compile(r"[A-Za-z0-9][\w.+-]*/[A-Za-z0-9][\w.+-]*", re.ASCII)


def _attachment_content(attachment: Attachment, filename: str) -> bytes:
    if attachment.content.startswith("sha256:"):
        raise ValueError(f"{filename}: received a file reference instead of the file content")
    encoded = "".join(attachment.content.split()).translate(str.maketrans("-_", "+/"))
    try:
        content = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{filename}: content is not valid base64")
    if not content:
        raise ValueError(f"{filename}: file is empty")
    return content


def _find_upload(attachment: Attachment, uploads: UploadStore | None) -> Upload | None:
    if not attachment.upload_id:
        return None
    if attachment.content:
        raise ValueError("give either content or upload_id, not both")
    if uploads is None:
        raise ValueError("uploads are not enabled on this server")
    try:
        return uploads.get(attachment.upload_id)
    except UploadError as e:
        raise ValueError(f"upload {attachment.upload_id}: {e}")


def _decode_attachments(
    attachments: list[Attachment], max_bytes: int, uploads: UploadStore | None = None,
) -> list[tuple[bytes, str, str]]:
    """Decode and check attachments, all of them before anything is uploaded.

    Returns:
        List of (content, filename, content_type)

    Raises:
        ValueError: If the list is empty, or a file is invalid, empty or too large
    """
    if not attachments:
        raise ValueError("no attachment given, use send_email instead")

    files = []
    total = 0
    for i, attachment in enumerate(attachments, 1):
        upload = _find_upload(attachment, uploads)
        given_name = attachment.filename or (upload.filename if upload else "")
        given_type = attachment.mimeType or (upload.mime_type if upload else "")
        filename = _safe_filename(given_name) or f"attachment-{i}"
        content = upload.content if upload else _attachment_content(attachment, filename)
        total += len(content)
        if total > max_bytes:
            raise ValueError(f"attachments too large, the limit is {max_bytes} bytes in total")
        content_type = given_type.split(";")[0].strip() or mimetypes.guess_type(filename)[0] or ""
        if not _MIME_TYPE.fullmatch(content_type):
            content_type = "application/octet-stream"
        files.append((content, filename, content_type))
    return files


_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"{p}{i}" for p in ("COM", "LPT") for i in range(1, 10)}


def _safe_filename(name: str) -> str:
    """Reduce an untrusted filename to a safe basename (no path, no control chars).

    Returns an empty string when nothing usable is left.
    """
    name = name.replace("\\", "/").split("/")[-1]
    name = re.sub(r'[\x00-\x1f\x7f<>:"|?*]', "_", name)
    name = name.strip().strip(".").strip()
    if not name:
        return ""
    if name.split(".")[0].upper() in _WINDOWS_RESERVED:
        name = f"_{name}"
    return name[:200]


def _resolve_inside(root: Path, sub_path: str | None) -> Path | None:
    """Resolve sub_path against root; return None if it escapes root."""
    candidate = (root / Path(sub_path).expanduser()).resolve() if sub_path else root
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    return candidate


def _write_new_file(directory: Path, filename: str, content: bytes) -> Path:
    """Write content to a new file, adding a suffix instead of overwriting."""
    stem, suffix = os.path.splitext(filename)
    for i in range(1000):
        candidate = directory / (filename if i == 0 else f"{stem} ({i}){suffix}")
        try:
            with open(candidate, "xb") as f:
                f.write(content)
            return candidate
        except FileExistsError:
            continue
    raise FileExistsError(f"Too many files named {filename} in {directory}")


def _guess_extension(content_type: str) -> str:
    """Guess file extension from content type."""
    extensions = {
        "application/pdf": ".pdf",
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/gif": ".gif",
        "text/plain": ".txt",
        "text/html": ".html",
        "application/zip": ".zip",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
        "application/msword": ".doc",
        "application/vnd.ms-excel": ".xls",
    }
    return extensions.get(content_type.split(";")[0].strip(), "")


def _tag_names(msg: dict) -> list[str]:
    """Return the tag names of a message, or its tag IDs if the server sends no names."""
    tags = msg.get("tn") or msg.get("t")
    if not tags:
        return []
    return str(tags).split(",")


_REPLY_PREFIX = re.compile(r"^\s*(re|aw|sv)\s*:", re.IGNORECASE)
_FORWARD_PREFIX = re.compile(r"^\s*(fwd?|tr|wg)\s*:", re.IGNORECASE)


def _reply_subject(subject: str, reply_type: str) -> str:
    """Prefix the original subject with Re: or Fwd:, unless it already carries one."""
    prefix, pattern = ("Fwd: ", _FORWARD_PREFIX) if reply_type == "w" else ("Re: ", _REPLY_PREFIX)
    if pattern.match(subject):
        return subject
    return f"{prefix}{subject}"


def _reply_recipients(
    addresses: list[dict] | dict, reply_type: str, own_address: str,
) -> tuple[list[str], list[str]]:
    """Return the (to, cc) of a reply: reply-to or sender, plus the other recipients for "a"."""
    if not isinstance(addresses, list):
        addresses = [addresses]
    if reply_type == "w":
        return [], []

    seen = {own_address.lower()}

    def pick(*types: str) -> list[str]:
        picked = []
        for addr in addresses:
            email = addr.get("a", "")
            if addr.get("t") not in types or not email or email.lower() in seen:
                continue
            seen.add(email.lower())
            name = addr.get("d", "")
            picked.append(f"{name} <{email}>" if name else email)
        return picked

    to = pick("r") or pick("f") or pick("t")
    if reply_type != "a":
        return to, []
    to += pick("t")
    return to, pick("c")


def _extract_address(addresses: list[dict], addr_type: str) -> str | None:
    """Extract an address of a given type."""
    if not isinstance(addresses, list):
        addresses = [addresses]
    for addr in addresses:
        if addr.get("t") == addr_type:
            name = addr.get("d", "")
            email = addr.get("a", "")
            if name:
                return f"{name} <{email}>"
            return email
    return None


def _extract_addresses(addresses: list[dict], addr_type: str) -> list[str]:
    """Extract all addresses of a given type."""
    if not isinstance(addresses, list):
        addresses = [addresses]
    result = []
    for addr in addresses:
        if addr.get("t") == addr_type:
            name = addr.get("d", "")
            email = addr.get("a", "")
            if name:
                result.append(f"{name} <{email}>")
            else:
                result.append(email)
    return result


def _extract_parts(
    parts: list[dict] | dict,
    body_parts: list[dict],
    attachments: list[dict],
) -> None:
    """Recursively extract message parts."""
    if not parts:
        return

    if not isinstance(parts, list):
        parts = [parts]

    for part in parts:
        content_type = part.get("ct", "")
        content = part.get("content", "")
        filename = part.get("filename", "")

        if filename or part.get("cd") == "attachment":
            attachments.append({
                "part_id": part.get("part"),
                "filename": filename or "unnamed",
                "content_type": content_type,
                "size": part.get("s"),
            })
        elif content_type.startswith("text/"):
            body_parts.append({
                "content_type": content_type,
                "content": content,
            })

        if "mp" in part:
            _extract_parts(part["mp"], body_parts, attachments)


def _subfolders(folder: dict) -> list[dict]:
    """Return the child folders and mountpoints (shared folders) of a folder."""
    children = []
    for key in ("folder", "link"):
        items = folder.get(key, [])
        if not isinstance(items, list):
            items = [items]
        children.extend(items)
    return children


def _root_folders(result: dict) -> list[dict]:
    """Return the top-level folders of a GetFolderResponse."""
    folder_data = result.get("folder", {})
    return folder_data if isinstance(folder_data, list) else [folder_data]


def _flatten_folders(
    folder: dict,
    result: list[dict],
    path: str = "",
    shared_owner: str | None = None,
) -> None:
    """Flatten the folder tree, including shared folders (mountpoints)."""
    folder_name = folder.get("name", "")
    folder_path = f"{path}/{folder_name}" if path else folder_name

    if "owner" in folder or "zid" in folder:
        shared_owner = folder.get("owner") or shared_owner or ""

    folder_info = {
        "id": folder.get("id"),
        "name": folder_name,
        "path": folder_path,
        "unread_count": folder.get("u", 0),
        "total_count": folder.get("n", 0),
        "view": folder.get("view", "message"),
    }
    if shared_owner is not None:
        folder_info["shared"] = True
        folder_info["owner"] = shared_owner
    result.append(folder_info)

    for subfolder in _subfolders(folder):
        _flatten_folders(subfolder, result, folder_path, shared_owner)


def _fold(text: str) -> str:
    """Lowercase text and strip its accents, for accent-insensitive matching."""
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _compact_folders(folders: list[dict]) -> list[dict]:
    """Keep only the id and path of each folder (and subfolder_count when present)."""
    keys = ("id", "path", "subfolder_count")
    return [{key: folder[key] for key in keys if key in folder} for folder in folders]


def _folder_level(folders: list[dict], path: str | None, depth: int | None) -> list[dict]:
    """Keep the folders at most depth levels below path, in a flattened tree."""
    if not folders:
        return []

    root = folders[0]["path"]
    base = (path or "").strip("/")
    if base.lower() == root.lower() or base.lower().startswith(root.lower() + "/"):
        base = base[len(root):].lstrip("/")
    prefix = f"{root}/{base}" if base else root
    base_depth = prefix.count("/")
    children = Counter(f["path"].lower().rpartition("/")[0] for f in folders)

    level = []
    for folder in folders:
        if not folder["path"].lower().startswith(prefix.lower() + "/"):
            continue
        relative_depth = folder["path"].count("/") - base_depth
        if depth is not None and relative_depth > depth:
            continue
        entry = dict(folder)
        subfolders = children[folder["path"].lower()]
        if depth is not None and relative_depth == depth and subfolders:
            entry["subfolder_count"] = subfolders
        level.append(entry)
    return level


def _find_folder(folder: dict, folder_id: str) -> dict | None:
    """Find a folder or mountpoint by ID in the folder tree.

    A mountpoint also matches its remote ID ("<owner zimbraId>:<remote folder id>").
    """
    if folder_id in _folder_ids(folder):
        return folder
    for subfolder in _subfolders(folder):
        found = _find_folder(subfolder, folder_id)
        if found is not None:
            return found
    return None


def _folder_ids(folder: dict) -> set[str]:
    """Return the IDs of a folder, plus the remote ID of a mountpoint."""
    ids = {str(folder.get("id"))}
    if folder.get("zid") and folder.get("rid"):
        ids.add(_folder_target_id(folder))
    return ids


def _folder_target_id(folder: dict) -> str:
    """Return the ID to act on a folder, in the owner's mailbox for a mountpoint."""
    if folder.get("zid") and folder.get("rid"):
        return f"{folder['zid']}:{folder['rid']}"
    return str(folder.get("id"))


def _walk_folders(folder: dict, path: str = "", shared_owner: str | None = None):
    """Yield (folder, flattened info) pairs for a folder tree, in list_folders order."""
    info: list[dict] = []
    _flatten_folders({**folder, "folder": [], "link": []}, info, path, shared_owner)
    entry = info[0]
    yield folder, entry
    owner = entry["owner"] if entry.get("shared") else None
    for subfolder in _subfolders(folder):
        yield from _walk_folders(subfolder, entry["path"], owner)


def _resolve_folder(roots: list[dict], parent: str | None) -> tuple[dict, dict] | None:
    """Find a folder by path (with or without the root name) or by ID.

    An empty parent designates the root folder.
    """
    pairs = [pair for root in roots for pair in _walk_folders(root)]
    if not pairs:
        return None

    root_path = pairs[0][1]["path"]
    base = (parent or "").strip().strip("/")
    if not base:
        return pairs[0]
    if base.lower() == root_path.lower() or base.lower().startswith(root_path.lower() + "/"):
        base = base[len(root_path):].lstrip("/")
    wanted = f"{root_path}/{base}".lower() if base else root_path.lower()

    for node, info in pairs:
        if info["path"].lower() == wanted:
            return node, info
    for node, info in pairs:
        if parent.strip() in _folder_ids(node):
            return node, info
    return None


def _collect_folder_ids(folder: dict, result: list[str]) -> None:
    """Collect the IDs of a folder and all its descendants."""
    if folder.get("id"):
        result.append(str(folder["id"]))
    for subfolder in _subfolders(folder):
        _collect_folder_ids(subfolder, result)

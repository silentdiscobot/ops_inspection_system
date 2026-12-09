"""Document storage and permission-scoped search for AI conversations."""

import io
import ipaddress
import json
import re
import sqlite3
import uuid
import zipfile
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

from defusedxml.common import DefusedXmlException
from openpyxl import load_workbook
from openpyxl.utils.cell import get_column_letter
from openpyxl.utils.exceptions import InvalidFileException
from pypdf import PdfReader, apply_configuration
from pypdf.errors import LimitReachedError, PdfReadError

import config
import models


MAX_UPLOAD = 5 * 1024 * 1024
MAX_BODY = 100_000
MAX_PDF_PAGES = 200
MAX_XLSX_ARCHIVE_SIZE = 32 * 1024 * 1024
MAX_XLSX_ROWS = 30_000
MAX_XLSX_CELL_SLOTS = 1_000_000
_OWNER = "d.owner_id = (SELECT id FROM users WHERE username = ?)"
_VISIBLE = f"({_OWNER} OR d.visibility = 'shared')"
_SUMMARY = """d.id, d.title, d.tags, d.owner, d.visibility, d.archived,
              d.source_type, d.source_conversation_id, d.source_message_id,
              d.filename, d.updated_at"""
_WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


class KnowledgeError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def attachment_path(token):
    return Path(config.DATA_DIR) / "knowledge" / uuid.UUID(token).hex


def _pdf_body(raw):
    sections = []
    length = 0
    try:
        with apply_configuration(
            maximum_declared_stream_length=2 * MAX_UPLOAD,
            array_based_stream_maximum_output_length=2 * MAX_UPLOAD,
            zlib_maximum_output_length=2 * MAX_UPLOAD,
            stream_decoding_work_maximum_length=4 * MAX_UPLOAD,
            page_tree_maximum_entries=10 * MAX_PDF_PAGES,
            page_tree_maximum_page_entries=64 * MAX_PDF_PAGES,
        ), PdfReader(io.BytesIO(raw), root_object_recovery_limit=1000) as reader:
            if reader.is_encrypted:
                raise KnowledgeError("PDF 已加密，请上传解除密码保护后的副本")
            try:
                page_count = len(reader.pages)
            except LimitReachedError as exc:
                raise KnowledgeError(f"PDF 页数或页面结构超过解析限制，最多支持 {MAX_PDF_PAGES} 页") from exc
            if page_count > MAX_PDF_PAGES:
                raise KnowledgeError(f"PDF 最多支持 {MAX_PDF_PAGES} 页，请分段上传")
            for number, page in enumerate(reader.pages, 1):
                text = page.extract_text().replace("\x00", "").strip()
                if not text:
                    continue
                # Keep text that resembles Markdown headings inside the original page section.
                text = re.sub(r"(?m)^#{1,6}(?=[ \t])", lambda match: "\\" + match[0], text)
                section = f"## 第 {number} 页\n\n{text}"
                length += len(section) + (2 if sections else 0)
                if length > MAX_BODY:
                    raise KnowledgeError("PDF 提取后的正文最多 100,000 字，请分段上传")
                sections.append(section)
    except KnowledgeError:
        raise
    except LimitReachedError as exc:
        raise KnowledgeError("PDF 内容超过解析限制，请分段上传") from exc
    except (PdfReadError, OSError, ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
        raise KnowledgeError("无法读取 PDF，请确认文件完整并可正常打开") from exc
    if not sections:
        raise KnowledgeError("PDF 未检测到可提取的文字，请上传带文字层的 PDF")
    return "\n\n".join(sections)


def _xlsx_body(raw):
    lines = []
    length = rows_checked = cell_slots = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if len(members) > 2000 or sum(member.file_size for member in members) > MAX_XLSX_ARCHIVE_SIZE:
                raise KnowledgeError("Excel 工作簿解压后过大，请拆分后上传")
        with closing(load_workbook(io.BytesIO(raw), read_only=True, data_only=True,
                                   keep_links=False)) as workbook:
            for sheet in workbook.worksheets:
                if sheet.sheet_state != "visible":
                    continue
                # Some writers record stale dimensions. Scan actual rows and enforce limits as we read.
                sheet.reset_dimensions()
                heading = f"## 工作表：{' '.join(sheet.title.splitlines())}"
                started = False
                for number, values in enumerate(sheet.iter_rows(values_only=True), 1):
                    rows_checked += 1
                    cell_slots += len(values)
                    if rows_checked > MAX_XLSX_ROWS or cell_slots > MAX_XLSX_CELL_SLOTS:
                        raise KnowledgeError("Excel 表格范围过大，请拆分工作簿或移除空白区域后上传")
                    populated = []
                    for column, value in enumerate(values, 1):
                        if value is None:
                            continue
                        text = " ".join(str(value).splitlines()).strip()
                        if text:
                            populated.append(f"{get_column_letter(column)}={text}")
                    if not populated:
                        continue
                    if not started:
                        lines.extend(("", heading, ""))
                        length += len(heading) + 3
                        started = True
                    row = f"第 {number} 行 · " + " | ".join(populated)
                    length += len(row) + 1
                    if length > MAX_BODY:
                        raise KnowledgeError("Excel 提取后的正文最多 100,000 字，请分段上传")
                    lines.append(row)
    except KnowledgeError:
        raise
    except (DefusedXmlException, ElementTree.ParseError, InvalidFileException, zipfile.BadZipFile,
            KeyError, IndexError, OSError, RuntimeError, TypeError, ValueError, NotImplementedError) as exc:
        raise KnowledgeError("无法读取 Excel，请确认文件可正常打开且为 .xlsx 格式") from exc
    if not lines:
        raise KnowledgeError("Excel 的可见工作表中没有可提取的单元格内容")
    return "\n".join(lines).lstrip()


def parse_upload(upload):
    filename = re.split(r"[/\\]", upload.filename or "")[-1]
    suffix = Path(filename).suffix.lower()
    if suffix == ".xls":
        raise KnowledgeError("请先将旧版 Excel（.xls）另存为 .xlsx 再上传")
    if suffix not in {".md", ".txt", ".docx", ".pdf", ".xlsx"}:
        raise KnowledgeError("支持 PDF、Excel（.xlsx）、DOCX、Markdown 和 UTF-8 TXT")
    raw = upload.stream.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD:
        raise KnowledgeError("文件最大为 5 MB", 413)
    if suffix == ".pdf":
        return filename[:255], raw, _pdf_body(raw)
    if suffix == ".xlsx":
        return filename[:255], raw, _xlsx_body(raw)
    try:
        if suffix == ".docx":
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                with archive.open("word/document.xml") as document:
                    xml = document.read(MAX_UPLOAD + 1)
            if len(xml) > MAX_UPLOAD:
                raise KnowledgeError("DOCX 正文过大")
            xml = xml.decode("utf-8-sig")
            if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
                raise KnowledgeError("DOCX 格式不受支持")
            root = ElementTree.fromstring(xml)
            paragraphs = []
            for paragraph in root.iter(_WORD_NS + "p"):
                value = "".join(item.text or "" for item in paragraph.iter(_WORD_NS + "t"))
                style = paragraph.find(f"{_WORD_NS}pPr/{_WORD_NS}pStyle")
                heading = re.fullmatch(r"Heading([1-6])", style.get(_WORD_NS + "val", ""),
                                       re.IGNORECASE) if style is not None else None
                paragraphs.append(("#" * int(heading[1]) + " " if heading else "") + value)
            body = "\n\n".join(paragraphs)
        else:
            body = raw.decode("utf-8-sig")
    except (ElementTree.ParseError, UnicodeDecodeError, zipfile.BadZipFile, KeyError,
            RuntimeError, OSError, NotImplementedError) as exc:
        raise KnowledgeError("无法读取文档，请检查 DOCX 格式或使用 UTF-8 文本") from exc
    return filename[:255], raw, _body(body)


def _body(value):
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise KnowledgeError("请输入有效的文档正文")
    if len(value) > MAX_BODY:
        raise KnowledgeError("文档正文最多 100,000 字")
    return value.strip()


def _fields(data, role, current=None):
    current = current or {}
    title = data.get("title", current.get("title", ""))
    tags = data.get("tags", current.get("tags", ""))
    visibility = data.get("visibility", current.get("visibility", "private"))
    if not isinstance(title, str) or not title.strip() or len(title) > 160:
        raise KnowledgeError("请填写标题，最长 160 字")
    if not isinstance(tags, str) or len(tags) > 200:
        raise KnowledgeError("标签最长 200 字")
    if visibility not in ("private", "shared"):
        raise KnowledgeError("无效的可见范围")
    if visibility == "shared" and role != "admin" and current.get("visibility") != "shared":
        raise KnowledgeError("仅管理员可发布团队共享文档", 403)
    return title.strip(), tags.strip(), visibility, _body(data.get("body", current.get("body")))


def _sections(body):
    headings = list(re.finditer(r"(?m)^#{1,6}[ \t]+(.+)$", body))
    if not headings or headings[0].start() > 0:
        yield from _chunks("正文", body[:headings[0].start()] if headings else body)
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        yield from _chunks(heading[1].strip()[:160], body[heading.end():end] or heading[1])


def _chunks(section, text):
    text = text.strip()
    for offset in range(0, len(text), 800):
        yield section, text[offset:offset + 900].strip()


def _index(conn, document_id, title, tags, body):
    conn.execute("DELETE FROM ai_knowledge_index WHERE document_id = ?", (document_id,))
    conn.executemany(
        """INSERT INTO ai_knowledge_index(document_id, title, tags, section, body)
           VALUES (?, ?, ?, ?, ?)""",
        ((document_id, title, tags, section, excerpt) for section, excerpt in _sections(body)),
    )


def save(data, username, role, *, upload=None, source=None):
    title, tags, visibility, body = _fields(data, role)
    token = uuid.uuid4().hex if upload else None
    path = None
    filename = upload[0] if upload else None
    try:
        if upload:
            candidate = attachment_path(token)
            candidate.parent.mkdir(parents=True, exist_ok=True)
            with candidate.open("xb") as file:
                path = candidate
                file.write(upload[1])
        with closing(models.get_conn()) as conn, conn:
            cursor = conn.execute(
                """INSERT INTO ai_knowledge_documents
                   (title, tags, visibility, body, owner, owner_id, source_type, source_conversation_id,
                    source_message_id, filename, attachment_token)
                   VALUES (?, ?, ?, ?, ?, (SELECT id FROM users WHERE username=?), ?, ?, ?, ?, ?)""",
                (title, tags, visibility, body, username, username, "upload" if upload else "conversation",
                 source[0] if source else None, source[1] if source else None, filename, token),
            )
            document_id = cursor.lastrowid
            _index(conn, document_id, title, tags, body)
    except Exception:
        if path:
            path.unlink(missing_ok=True)
        raise
    return document_id


def _document(conn, document_id, username):
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        f"""SELECT {_SUMMARY}, d.body, d.attachment_token, ({_OWNER}) AS editable
            FROM ai_knowledge_documents d
            WHERE d.id = ? AND {_VISIBLE} AND (d.archived = 0 OR {_OWNER})""",
        (username, document_id, username, username),
    ).fetchone()
    if row is None:
        raise KnowledgeError("文档不存在或无权访问", 404)
    return dict(row)


def get_document(document_id, username):
    if not 0 < document_id < 2**63:
        raise KnowledgeError("文档不存在或无权访问", 404)
    with closing(models.get_conn()) as conn:
        return _document(conn, document_id, username)


def update(document_id, data, username, role):
    if not 0 < document_id < 2**63:
        raise KnowledgeError("文档不存在或无权访问", 404)
    with closing(models.get_conn()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        current = _document(conn, document_id, username)
        if not current["editable"]:
            raise KnowledgeError("仅文档所有者可编辑或归档", 403)
        title, tags, visibility, body = _fields(data, role, current)
        archived = data.get("archived", bool(current["archived"]))
        if not isinstance(archived, bool):
            raise KnowledgeError("无效的归档状态")
        conn.execute(
            """UPDATE ai_knowledge_documents SET title=?, tags=?, visibility=?, body=?,
               archived=?, updated_at=CURRENT_TIMESTAMP WHERE id=?""",
            (title, tags, visibility, body, archived, document_id),
        )
        _index(conn, document_id, title, tags, body)


def _terms(query):
    tokens = re.findall(r"[\u3400-\u9fff]+|[a-zA-Z0-9_.-]{3,}", query[:500])
    terms = []
    for token in tokens:
        if re.fullmatch(r"[\u3400-\u9fff]+", token) and len(token) > 3:
            terms.extend(token[i:i + 3] for i in range(len(token) - 2))
        elif len(token) >= 3:
            terms.append(token)
    return " OR ".join(f'"{word}"' for word in list(dict.fromkeys(terms))[:36])


def list_documents(username, query="", archived=False):
    with closing(models.get_conn()) as conn:
        conn.row_factory = sqlite3.Row
        sql = f"""SELECT d.id, d.title, d.tags, d.visibility, d.source_type, d.updated_at
                  FROM ai_knowledge_documents d WHERE {_VISIBLE}
                  AND d.archived = ? AND (d.archived = 0 OR {_OWNER})"""
        params = [username, bool(archived), username]
        if query:
            # LIKE covers short Chinese terms that fall below the trigram minimum.
            escaped = query.replace("!", "!!").replace("%", "!%").replace("_", "!_")
            sql += """ AND (d.title LIKE ? ESCAPE '!' OR d.tags LIKE ? ESCAPE '!'
                       OR d.body LIKE ? ESCAPE '!')"""
            params.extend([f"%{escaped}%"] * 3)
        return [dict(row) for row in conn.execute(sql + " ORDER BY d.id DESC LIMIT 100", params)]


def citations(username, query, document_ids, auto):
    with closing(models.get_conn()) as conn:
        conn.row_factory = sqlite3.Row
        terms = _terms(query)
        base = f"""SELECT d.id, d.title, i.section, i.body
                   FROM ai_knowledge_index i JOIN ai_knowledge_documents d ON d.id=i.document_id
                   WHERE {_VISIBLE} AND d.archived = 0"""
        match = " AND ai_knowledge_index MATCH ? ORDER BY bm25(ai_knowledge_index, 0, 4, 2, 2, 1)"
        results = []
        for document_id in document_ids:
            scope = base + " AND d.id = ?"
            params = (username, document_id)
            rows = conn.execute(scope + match + " LIMIT 2", (*params, terms)).fetchall() if terms else []
            if not rows:
                rows = conn.execute(scope + " ORDER BY i.rowid LIMIT 2", params).fetchall()
            if not rows:
                raise KnowledgeError("有选中的知识文档已归档或不可访问", 404)
            results.extend(dict(row) for row in rows)
        if auto and len(results) < 6:
            seen_ids = {row["id"] for row in results}
            if terms:
                rows = conn.execute(base + match + " LIMIT 24", (username, terms))
            else:
                short = query.strip()
                if not short or len(short) > 2:
                    return results
                rows = conn.execute(base + """ AND (instr(i.title, ?) OR instr(i.section, ?)
                                    OR instr(i.body, ?)) ORDER BY i.rowid LIMIT 24""",
                                    (username, short, short, short))
            for row in rows:
                if row["id"] not in seen_ids:
                    results.append(dict(row))
                    seen_ids.add(row["id"])
                if len(results) == 6:
                    break
        return results


def has_conversation_context(conversation_id):
    with closing(models.get_conn()) as conn:
        return conn.execute(
            "SELECT 1 FROM ai_knowledge_contexts WHERE conversation_id=? LIMIT 1",
            (conversation_id,),
        ).fetchone() is not None


def allow_provider(provider):
    if config.AI_KNOWLEDGE_ALLOW_CLOUD:
        return True
    if provider.get("deployment") != "local":
        return False
    host = urlsplit(provider.get("base_url") or "").hostname
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or any(
        address in ipaddress.ip_network(network)
        for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    )


def record_context(conversation_id, message_id, excerpts):
    sources = [{key: row[key] for key in ("id", "title", "section")} for row in excerpts]
    with closing(models.get_conn()) as conn, conn:
        conn.execute(
            """INSERT INTO ai_knowledge_contexts(conversation_id, message_id, citations)
               VALUES (?, ?, ?) ON CONFLICT(message_id) DO UPDATE SET citations=excluded.citations""",
            (conversation_id, message_id, json.dumps(sources, ensure_ascii=False)),
        )


def conversation_sources(conversation_id):
    with closing(models.get_conn()) as conn:
        return {message_id: json.loads(citations_json) for message_id, citations_json in conn.execute(
            "SELECT message_id, citations FROM ai_knowledge_contexts WHERE conversation_id=?",
            (conversation_id,),
        )}

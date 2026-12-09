"""Persistent notification channel configuration and SMTP delivery."""

import json
import re
import smtplib
import ssl
from email.headerregistry import Address
from email.errors import MessageDefect, MessageError
from email.message import EmailMessage
from urllib.parse import urlsplit

import config
from crypto_utils import aes_gcm_decrypt, aes_gcm_encrypt


TYPES = {"wecom": "企业微信", "email": "邮箱", "feishu": "飞书", "dingtalk": "钉钉", "generic": "自定义 Webhook"}
SMTP_SECURITY = {"starttls": "STARTTLS", "tls": "SSL/TLS"}


def settings(channel):
    return json.loads(aes_gcm_decrypt(config.load_aes_key(), channel["encrypted_settings"]))


def public_channel(channel):
    fields = {field: channel[field] for field in ("id", "name", "kind", "enabled")}
    if channel["kind"] == "email":
        fields.update({key: value for key, value in settings(channel).items() if key != "password"})
    return fields


def save_channel(conn, values):
    channel_id = int(values["channel_id"]) if values.get("channel_id") else None
    existing = None
    if channel_id is not None:
        existing = conn.execute("SELECT * FROM monitor_notification_channels WHERE id=?", (channel_id,)).fetchone()
        if not existing:
            raise ValueError("通知渠道不存在")
    name = values.get("name", "").strip()
    kind = values.get("kind")
    if not name or len(name) > 80 or not name.isprintable():
        raise ValueError("请填写不超过 80 个字符的渠道名称")
    if kind not in TYPES:
        raise ValueError("请选择通知渠道类型")
    previous = settings(existing) if existing and existing["kind"] == kind else {}
    destination = email_settings(values, previous) if kind == "email" else webhook_settings(values, previous)
    encrypted = aes_gcm_encrypt(config.load_aes_key(), json.dumps(destination, ensure_ascii=False))
    enabled = values.get("enabled") == "on"
    if existing:
        conn.execute("""UPDATE monitor_notification_channels
            SET name=?,kind=?,encrypted_settings=?,enabled=? WHERE id=?""",
                     (name, kind, encrypted, enabled, channel_id))
        if not enabled:
            cancel_queued(conn, channel_id)
    else:
        conn.execute("""INSERT INTO monitor_notification_channels(name,kind,encrypted_settings,enabled)
            VALUES(?,?,?,?)""", (name, kind, encrypted, enabled))


def delete_channel(conn, channel_id):
    if not conn.execute("DELETE FROM monitor_notification_channels WHERE id=?", (channel_id,)).rowcount:
        raise ValueError("通知渠道不存在")
    cancel_queued(conn, channel_id)


def cancel_queued(conn, channel_id):
    conn.execute("UPDATE monitor_delivery SET state='failed' WHERE state='queued' AND channel=?",
                 (f"db:{channel_id}",))


def webhook_settings(values, previous):
    url = values.get("webhook_url", "").strip() or previous.get("url", "")
    parsed = urlsplit(url)
    if (len(url) > 2048 or any(char.isspace() or not char.isprintable() for char in url)
            or parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError("请填写有效的 HTTPS Webhook 地址")
    if parsed.port == 0:
        raise ValueError("Webhook 端口须在 1–65535 之间")
    return {"url": url}


def email_settings(values, previous):
    host = values.get("smtp_host", "").strip()
    security = values.get("smtp_security")
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", host) or security not in SMTP_SECURITY:
        raise ValueError("请填写 SMTP 主机并选择加密方式")
    port = int(values.get("smtp_port", "").strip() or ("465" if security == "tls" else "587"))
    if not 1 <= port <= 65535:
        raise ValueError("SMTP 端口须在 1–65535 之间")
    sender = normalize_address(values.get("email_from", "").strip())
    recipients = list(dict.fromkeys(normalize_address(value.strip()) for value in
                                   re.split("[,;，；]", values.get("email_to", "")) if value.strip()))
    if not 1 <= len(recipients) <= 30:
        raise ValueError("请填写 1 至 30 个收件人")
    username = values.get("smtp_username", "").strip()
    password = values.get("smtp_password", "")
    if username and not password and username == previous.get("username"):
        password = previous.get("password", "")
    if username and not password:
        raise ValueError("请填写 SMTP 密码或授权码")
    return {"host": host, "port": port, "security": security, "sender": sender,
            "recipients": recipients, "username": username, "password": password if username else ""}


def normalize_address(value):
    try:
        address = Address(addr_spec=value)
        if not address.username or not address.domain or len(value) > 254:
            raise ValueError
        return address.addr_spec
    except (ValueError, MessageDefect, MessageError):
        raise ValueError("请核对发件人和收件人的邮箱地址") from None


def deliver_email(destination, item):
    message = EmailMessage()
    message["From"] = destination["sender"]
    message["To"] = ", ".join(destination["recipients"])
    message["Subject"] = f"基础监控台 · 故障 #{item['incident_id']}"
    message.set_content(item["message"])
    options = {"host": destination["host"], "port": destination["port"], "timeout": 8}
    context = ssl.create_default_context()
    connection = (smtplib.SMTP_SSL(context=context, **options) if destination["security"] == "tls"
                  else smtplib.SMTP(**options))
    with connection as smtp:
        if destination["security"] == "starttls":
            smtp.starttls(context=context)
        if destination["username"]:
            smtp.login(destination["username"], destination["password"])
        smtp.send_message(message)

"""Independent health checks and durable, evidence-based incident handling."""

import hashlib
import http.client
import json
import logging
import os
import re
import shlex
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime
from typing import NamedTuple
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import ai_service
import config
import models
import monitor_channels
from inspection import connect_ssh, create_ssh_client, parse_disks, parse_mem, parse_proc_cpu


LOG = logging.getLogger(__name__)

STATUS = {
    "queued": "待诊断", "diagnosing": "诊断中", "pending": "待处理",
    "repair_queued": "待执行", "repairing": "执行中", "verifying": "复检中",
    "closed": "已恢复 · 已归档", "dismissed": "已终止 · 已归档",
}
SYSTEMD_RESTART = re.compile(r"(?:sudo -n )?systemctl restart ([A-Za-z0-9_][A-Za-z0-9_.@:-]{0,127}\.service)")
SYSTEMD_STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "unknown"}
RESTARTABLE_STATES = {"inactive", "failed"}
REVERSE_DEPENDENCIES = ("RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf")
RESOURCE_LABELS = {"cpu": "CPU 使用率", "memory": "内存使用率", "disk": "磁盘使用率"}
RULE_LEVELS = {"warning": "警告", "severe": "严重", "critical": "紧急"}
RECOMMENDED_REMINDER_MINUTES = {"warning": 60, "severe": 30, "critical": 10}
SERVER_STATE_ORDER = ("critical", "severe", "warning", "alert", "stale", "observing", "waiting", "healthy", "paused")
SERVER_STATES = {"healthy": "正常", **RULE_LEVELS, "paused": "暂停", "alert": "探测异常",
                 "observing": "异常观察", "stale": "探测超期", "waiting": "等待首检"}
HTTP_PROTOCOLS = {"http", "https"}
PROTOCOLS = {"server": ("ssh", "tcp", *RESOURCE_LABELS), "service": ("http", "https", "tcp")}
PROTOCOL_LABELS = {**{name: name.upper() for group in PROTOCOLS.values() for name in group}, **RESOURCE_LABELS}


class ProbeResult(NamedTuple):
    ok: bool
    detail: str
    target: str
    threshold_alert: bool = False


@contextmanager
def db(write=False):
    with closing(models.get_conn()) as conn:
        conn.row_factory = models.row_to_dict
        with conn:
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn


def timestamp(value):
    return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S") if value else "—"


def deployment_channels():
    """Webhook endpoints are managed by deployment configuration."""
    raw = os.getenv("OPS_MONITOR_WEBHOOKS", "").strip()
    if not raw:
        return {}
    try:
        entries = json.loads(raw)
        if not isinstance(entries, dict):
            return {}
        result = {}
        for name, entry in entries.items():
            if not isinstance(entry, dict) or not re.fullmatch(r"[\w-]{1,40}", name):
                continue
            url = entry.get("url")
            fmt = entry.get("type", "generic")
            if not isinstance(url, str) or not isinstance(fmt, str) or fmt not in {"generic", "wecom", "dingtalk", "feishu"}:
                continue
            parsed = urlsplit(url)
            if parsed.scheme == "https" and parsed.hostname and not (parsed.username or parsed.password or parsed.fragment):
                result[name] = (url, fmt)
        return result
    except ValueError:
        return {}


def channels():
    destinations = dict(deployment_channels())
    with db() as conn:
        destinations.update({f"db:{row['id']}": row for row in conn.execute(
            "SELECT * FROM monitor_notification_channels WHERE enabled=1 ORDER BY id")})
    return destinations


def channel_names():
    return [key if isinstance(item, tuple) else item["name"] for key, item in channels().items()]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get_target(check):
    service = models.get_service(check["asset_id"]) if check["kind"] == "service" else None
    if check["kind"] == "service" and not service:
        return None, None
    server_id = service["server_id"] if service else check["asset_id"]
    return models.get_server(server_id), service


def target_label(check, server, service):
    if service:
        return service["name"]
    if server:
        return server.get("name") or server.get("ip") or str(server["id"])
    return f"资产 #{check['asset_id']}"


def restart_command(service):
    return (service.get("restart_command") or "").strip() if service else ""


def restart_pin(server, command):
    value = json.dumps([server["id"], server["ip"], server["port"], server["username"], command])
    return hashlib.sha256(value.encode()).hexdigest()


def add_event(conn, incident_id, label, detail, actor="系统"):
    conn.execute(
        "INSERT INTO monitor_events(incident_id, at, label, actor, detail) VALUES(?,?,?,?,?)",
        (incident_id, time.time(), label, actor, detail),
    )


def queue_message(conn, incident, label, detail, destinations, *, reminder=False):
    level = RULE_LEVELS.get(incident["severity"])
    heading = f"{level} · {label}" if level else label
    message = f"【基础监控台 · {heading}】{incident['target']}（故障 #{incident['id']}）\n{detail}"
    conn.executemany(
        "INSERT INTO monitor_delivery(incident_id, channel, message, is_reminder) VALUES(?,?,?,?)",
        [(incident["id"], name, message, reminder) for name in destinations],
    )


def announce(conn, check, incident, reason):
    if incident["announced"] or not check["notify"]:
        return
    destinations = channels()
    if destinations:
        queue_message(conn, incident, "待处理", reason, destinations)
        conn.execute("UPDATE monitor_incidents SET announced=1, reminder_at=? WHERE id=?",
                     (time.time(), incident["id"]))


def handoff_auto_repair(conn, check, incident, reason):
    conn.execute("UPDATE monitor_incidents SET status='pending' WHERE id=?", (incident["id"],))
    add_event(conn, incident["id"], "自动修复已转人工", f"{reason}。")
    announce(conn, check, incident, f"{reason}，请人工处理。")


def ai_auto_repair_enabled(conn):
    row = conn.execute("SELECT ai_auto_repair FROM monitor_settings WHERE id=1").fetchone()
    return bool(row["ai_auto_repair"]) if row else config.MONITOR_AI_AUTO_REPAIR


def save_ai_auto_repair(conn, value):
    if value not in ("0", "1"):
        raise ValueError("请选择开启或关闭 AI 自动修复")
    enabled = value == "1"
    conn.execute("""INSERT INTO monitor_settings(id, ai_auto_repair) VALUES(1,?)
        ON CONFLICT(id) DO UPDATE SET ai_auto_repair=excluded.ai_auto_repair""", (enabled,))
    if not enabled:
        incidents = conn.execute("""SELECT * FROM monitor_incidents
            WHERE auto=1 AND attempted=0 AND status IN ('repair_queued', 'repairing')""").fetchall()
        for incident in incidents:
            check = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (incident["check_id"],)).fetchone()
            handoff_auto_repair(conn, check, incident, "自动修复已停用")


def reminder_intervals(conn):
    intervals = dict.fromkeys(RULE_LEVELS, 0)
    intervals.update({row["severity"]: row["interval_minutes"] for row in conn.execute(
        "SELECT severity, interval_minutes FROM monitor_reminder_settings")})
    return intervals


def save_reminder_intervals(conn, values):
    intervals = {}
    for severity, label in RULE_LEVELS.items():
        raw = values.get(severity, "").strip()
        if not re.fullmatch(r"[0-9]{1,18}", raw) or int(raw) > (2**63 - 1) // 60:
            raise ValueError(f"{label}提醒间隔须为非负整数分钟")
        intervals[severity] = int(raw)
    previous = reminder_intervals(conn)
    now = time.time()
    for severity, interval in intervals.items():
        if interval == previous[severity]:
            continue
        conn.execute("""INSERT INTO monitor_reminder_settings(severity, interval_minutes) VALUES(?,?)
            ON CONFLICT(severity) DO UPDATE SET interval_minutes=excluded.interval_minutes""", (severity, interval))
        conn.execute("""UPDATE monitor_incidents SET reminder_at=?
            WHERE severity=? AND announced=1 AND closed_at IS NULL""", (now, severity))
        conn.execute("""UPDATE monitor_delivery SET state='cancelled'
            WHERE state='queued' AND is_reminder=1 AND incident_id IN
                (SELECT id FROM monitor_incidents WHERE severity=? AND closed_at IS NULL)""", (severity,))


def cancel_pending_reminders(conn, incident_id):
    conn.execute("""UPDATE monitor_delivery SET state='cancelled'
        WHERE incident_id=? AND state='queued' AND is_reminder=1""", (incident_id,))


def read_checks(kind):
    with db() as conn:
        checks = conn.execute(
            """SELECT c.*, i.id AS incident_id, i.status AS incident_status, i.severity AS incident_severity,
                      r.name AS rule_name, r.severity AS rule_severity FROM monitor_checks c
               LEFT JOIN monitor_incidents i ON i.check_id=c.id AND i.closed_at IS NULL
               LEFT JOIN monitor_rules r ON r.id=c.rule_id
               WHERE c.kind=? AND c.retired=0 ORDER BY c.id DESC""", (kind,),
        ).fetchall()
    now = time.time()
    for check in checks:
        if not check["enabled"]:
            state = "paused"
        elif check["incident_id"]:
            state = "alert"
        elif now > check["next_probe"] + max(60, check["interval_seconds"] * 2) and check["last_probe"]:
            state = "stale"
        elif check["ok"] is None:
            state = "waiting"
        else:
            state = "healthy" if check["ok"] else "observing"
        check["state"] = state
    return checks


def group_server_checks(checks):
    groups = {}
    for check in checks:
        group = groups.setdefault(check["asset_id"], {
            "asset_id": check["asset_id"], "checks": [], "rules": {},
            "state": "paused", "last_probe": None,
        })
        group["checks"].append(check)
        state = (check["incident_severity"] or "alert") if check["state"] == "alert" else check["state"]
        if SERVER_STATE_ORDER.index(state) < SERVER_STATE_ORDER.index(group["state"]):
            group["state"] = state
        if check["last_probe"] and check["last_probe"] > (group["last_probe"] or 0):
            group["last_probe"] = check["last_probe"]
        if check["rule_id"]:
            group["rules"][check["rule_severity"]] = check
    return sorted(groups.values(), key=lambda group: (SERVER_STATE_ORDER.index(group["state"]), -group["asset_id"]))


def monitored_server_ids():
    with db() as conn:
        return {row["asset_id"] for row in conn.execute(
            "SELECT DISTINCT asset_id FROM monitor_checks WHERE kind='server' AND retired=0")}


def save_check(kind, values):
    params = check_parameters(kind, values)
    check_id = int(values["check_id"]) if values.get("check_id") else None
    with db(write=True) as conn:
        if check_id:
            check = conn.execute("SELECT * FROM monitor_checks WHERE id=? AND kind=? AND retired=0",
                                 (check_id, kind)).fetchone()
            if not check:
                raise ValueError("监控配置不存在")
            if check["rule_id"]:
                raise ValueError("此检查由阈值规则管理，请到阈值规则页修改")
            if tuple(check[field] for field in ("asset_id", "protocol", "port", "path")) != params[1:5]:
                archive_changed_check(conn, check, "检查目标已更换，原故障已归档")
            else:
                note_check_updated(conn, check, "检查配置已更新，将按新配置重新探测")
            conn.execute("""UPDATE monitor_checks SET kind=?, asset_id=?, protocol=?, port=?, path=?,
                interval_seconds=?, failure_limit=?, recovery_limit=?, ai_enabled=?, notify=?, auto_pin=?,
                threshold=?, status_min=?, status_max=?,
                enabled=CASE WHEN kind='server' THEN NOT EXISTS(
                    SELECT 1 FROM monitor_paused_servers WHERE server_id=?) ELSE enabled END,
                next_probe=0, ok=NULL, last_probe=NULL, detail='', failures=0, successes=0, revision=revision+1
                WHERE id=?""", (*params, params[1], check_id))
        else:
            insert_checks(conn, [params])


def save_resource_checks(values):
    checks = []
    for protocol in RESOURCE_LABELS:
        threshold = values.get(f"{protocol}_threshold", "").strip()
        if threshold:
            checks.append(check_parameters("server", {
                **values, "protocol": protocol, "resource_threshold": threshold,
            }))
    if not checks:
        raise ValueError("请至少填写一项资源阈值")
    with db(write=True) as conn:
        insert_checks(conn, checks)


def read_resource_rules():
    with db() as conn:
        conn.execute("BEGIN")
        rules = conn.execute("SELECT * FROM monitor_rules ORDER BY id DESC").fetchall()
        owners = {(row["server_id"], row["severity"]): row["rule_id"]
                  for row in conn.execute("SELECT * FROM monitor_rule_assets")}
    return rules, owners


def save_resource_rule(values, server_ids):
    name = values.get("name", "").strip()
    severity = values.get("severity")
    if not name or len(name) > 80 or not name.isprintable():
        raise ValueError("请填写不超过 80 个字符的规则名称")
    if severity not in RULE_LEVELS:
        raise ValueError("请选择告警级别")
    thresholds = {}
    for protocol, label in RESOURCE_LABELS.items():
        value = values.get(f"{protocol}_threshold", "").strip()
        thresholds[protocol] = read_threshold(value, 0.01, 100, f"{label}阈值须在 0.01–100% 之间") if value else None
    connectivity = values.get("connectivity", "")
    if connectivity not in ("", "ssh", "tcp"):
        raise ValueError("请选择有效的连通性检查方式")
    port = int(values.get("connectivity_port", "")) if connectivity == "tcp" else 0
    if connectivity == "tcp" and not 1 <= port <= 65535:
        raise ValueError("TCP 端口须在 1–65535 之间")
    raw_latency = values.get("latency_threshold", "").strip()
    latency = read_threshold(raw_latency, 1, 30000, "响应时间阈值须在 1–30000 毫秒之间") if connectivity and raw_latency else None
    if not connectivity and all(threshold is None for threshold in thresholds.values()):
        raise ValueError("请至少设置一项资源阈值或连通性检查")
    path = disk_path(values) if thresholds["disk"] is not None else ""
    settings = (*check_timing(values), values.get("ai") == "on", values.get("notify") == "on")
    rule_id = int(values["rule_id"]) if values.get("rule_id") else None
    selected = {int(server_id) for server_id in server_ids}
    with db(write=True) as conn:
        existing_assets = set()
        previous_severity = severity
        if rule_id is not None:
            rule = conn.execute("SELECT revision,severity FROM monitor_rules WHERE id=?", (rule_id,)).fetchone()
            if not rule or rule["revision"] != int(values.get("revision", "")):
                raise ValueError("规则已变更，请刷新后重新编辑")
            existing_assets = {row["server_id"] for row in conn.execute(
                "SELECT server_id FROM monitor_rule_assets WHERE rule_id=?", (rule_id,))}
            previous_severity = rule["severity"]
        servers = {row["id"]: row for row in conn.execute("""SELECT s.id, s.name, s.ip, a.rule_id
            FROM servers s LEFT JOIN monitor_rule_assets a ON a.server_id=s.id AND a.severity=?""", (severity,))}
        for server_id in selected:
            server = servers.get(server_id)
            if server is None:
                raise ValueError("部分服务器已删除，请刷新后重新选择")
            if server["rule_id"] is not None and server["rule_id"] != rule_id:
                raise ValueError(f"{server['name'] or server['ip']}已加入其他{RULE_LEVELS[severity]}规则，请刷新资产列表")
        fields = (name, severity, *thresholds.values(), path, *settings, connectivity, port, latency)
        if rule_id is None:
            rule_id = conn.execute("""INSERT INTO monitor_rules(name, severity, cpu_threshold, memory_threshold,
                disk_threshold, disk_path, interval_seconds, failure_limit, recovery_limit, ai_enabled, notify,
                connectivity, connectivity_port, latency_threshold) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", fields).lastrowid
        else:
            conn.execute("""UPDATE monitor_rules SET name=?, severity=?, cpu_threshold=?, memory_threshold=?,
                disk_threshold=?, disk_path=?, interval_seconds=?, failure_limit=?, recovery_limit=?,
                ai_enabled=?, notify=?, connectivity=?, connectivity_port=?, latency_threshold=?,
                revision=revision+1 WHERE id=?""", (*fields, rule_id))
        endpoints = {(protocol, 0, path if protocol == "disk" else ""): threshold
                     for protocol, threshold in thresholds.items() if threshold is not None}
        if connectivity:
            endpoints[(connectivity, port, "")] = latency
        sync_resource_checks(conn, rule_id, selected, endpoints, settings, severity, previous_severity != severity)
        if previous_severity != severity:
            conn.execute("DELETE FROM monitor_rule_assets WHERE rule_id=?", (rule_id,))
            existing_assets.clear()
        conn.executemany("DELETE FROM monitor_rule_assets WHERE server_id=? AND rule_id=?",
                         [(server_id, rule_id) for server_id in existing_assets - selected])
        conn.executemany("INSERT INTO monitor_rule_assets(server_id, rule_id, severity) VALUES(?,?,?)",
                         [(server_id, rule_id, severity) for server_id in selected - existing_assets])


def delete_resource_rule(rule_id, revision, actor):
    with db(write=True) as conn:
        rule = conn.execute("SELECT revision FROM monitor_rules WHERE id=?", (rule_id,)).fetchone()
        if not rule or rule["revision"] != revision:
            raise ValueError("规则已变更，请刷新后重试")
        for check in conn.execute("SELECT * FROM monitor_checks WHERE rule_id=? AND retired=0", (rule_id,)).fetchall():
            retire_rule_check(conn, check, "阈值规则已删除", actor)
        conn.execute("UPDATE monitor_checks SET rule_id=NULL WHERE rule_id=?", (rule_id,))
        conn.execute("DELETE FROM monitor_rule_assets WHERE rule_id=?", (rule_id,))
        conn.execute("DELETE FROM monitor_rules WHERE id=?", (rule_id,))


def retire_rule_check(conn, check, reason, actor="系统"):
    conn.execute("""UPDATE monitor_checks SET retired=1, enabled=0, revision=revision+1
        WHERE id=?""", (check["id"],))
    archive_changed_check(conn, check, reason, actor)


def archive_changed_check(conn, check, reason, actor="系统"):
    incident = conn.execute("SELECT * FROM monitor_incidents WHERE check_id=? AND closed_at IS NULL",
                            (check["id"],)).fetchone()
    if incident:
        cancel_pending_reminders(conn, incident["id"])
        conn.execute("UPDATE monitor_incidents SET status='dismissed',closed_at=? WHERE id=?",
                     (time.time(), incident["id"]))
        add_event(conn, incident["id"], "监控配置变更", reason, actor)
        if incident["announced"]:
            queue_message(conn, incident, "已终止", reason, channels())


def note_check_updated(conn, check, reason, severity=None):
    incident = conn.execute("SELECT * FROM monitor_incidents WHERE check_id=? AND closed_at IS NULL",
                            (check["id"],)).fetchone()
    if not incident:
        return
    status = incident["status"]
    if status == "diagnosing":
        status = "queued"
    elif status == "repair_queued" or (status == "repairing" and not incident["attempted"]):
        status = "pending"
    cancel_pending_reminders(conn, incident["id"])
    conn.execute("UPDATE monitor_incidents SET status=?, severity=?, reminder_at=? WHERE id=?",
                 (status, severity if severity is not None else incident["severity"], time.time(), incident["id"]))
    add_event(conn, incident["id"], "监控配置变更", reason)


def sync_resource_checks(conn, rule_id, assets, endpoints, settings, severity, severity_changed):
    desired = {(asset_id, protocol, port, path): threshold
               for asset_id in assets for (protocol, port, path), threshold in endpoints.items()}
    for row in conn.execute("SELECT * FROM monitor_checks WHERE rule_id=? AND retired=0", (rule_id,)).fetchall():
        if (row["asset_id"], row["protocol"], row["port"], row["path"]) not in desired:
            retire_rule_check(conn, row, "服务器或监控项已从阈值规则移除")
    paused = {row["server_id"] for row in conn.execute("SELECT server_id FROM monitor_paused_servers")}
    fields = ("interval_seconds", "failure_limit", "recovery_limit", "ai_enabled", "notify", "threshold", "rule_id", "enabled", "retired")
    for (asset_id, protocol, port, path), threshold in desired.items():
        row = conn.execute("""SELECT * FROM monitor_checks WHERE kind='server' AND asset_id=?
            AND protocol=? AND port=? AND path=? AND (rule_id=? OR (rule_id IS NULL AND retired=0))
            ORDER BY rule_id IS NULL LIMIT 1""", (asset_id, protocol, port, path, rule_id)).fetchone()
        params = (*settings, threshold, rule_id, asset_id not in paused, 0)
        if row is None:
            conn.execute("""INSERT INTO monitor_checks(kind, asset_id, protocol, port, path,
                interval_seconds, failure_limit, recovery_limit, ai_enabled, notify, threshold, rule_id, enabled, retired)
                VALUES('server',?,?,?,?,?,?,?,?,?,?,?,?,?)""", (asset_id, protocol, port, path, *params))
        elif severity_changed or tuple(row[field] for field in fields) != params:
            note_check_updated(conn, row, "阈值规则已更新，将按新配置重新探测", severity)
            conn.execute("""UPDATE monitor_checks SET interval_seconds=?, failure_limit=?, recovery_limit=?,
                ai_enabled=?, notify=?, threshold=?, rule_id=?, enabled=?, retired=?, revision=revision+1,
                ok=NULL, last_probe=NULL, next_probe=0, failures=0, successes=0, detail='' WHERE id=?""",
                         (*params, row["id"]))


def insert_checks(conn, checks):
    paused = {row["server_id"] for row in conn.execute("SELECT server_id FROM monitor_paused_servers")}
    conn.executemany("""INSERT INTO monitor_checks(kind, asset_id, protocol, port, path,
        interval_seconds, failure_limit, recovery_limit, ai_enabled, notify, auto_pin, threshold,
        status_min, status_max, enabled) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     [(*params, params[0] != "server" or params[1] not in paused) for params in checks])


def check_parameters(kind, values):
    asset_id = int(values.get("asset_id", ""))
    protocol = values.get("protocol")
    if protocol not in PROTOCOLS[kind]:
        raise ValueError("请选择适用于该资产类型的探测方式")
    uses_port = protocol in (HTTP_PROTOCOLS | {"tcp"})
    port = int(values.get("port", "")) if uses_port else 0
    path = ""
    if protocol in HTTP_PROTOCOLS:
        path = values.get("path", "").strip() or "/"
    elif protocol == "disk":
        path = disk_path(values)
    if uses_port and not 1 <= port <= 65535:
        raise ValueError("端口须在 1–65535 之间")
    if protocol in HTTP_PROTOCOLS and (not re.fullmatch(r"/[!-~]{0,199}", path) or path.startswith("//")
                 or any(char in path for char in "?#\\\"<>")):
        raise ValueError("请输入以 / 开头的探测路径，长度最多 200 字符")
    threshold = None
    status_min, status_max = 200, 299
    if protocol in RESOURCE_LABELS:
        threshold = read_threshold(values.get("resource_threshold", ""), 0.01, 100,
                                   f"{RESOURCE_LABELS[protocol]}阈值须在 0.01–100% 之间")
    elif values.get("latency_threshold", "").strip():
        threshold = read_threshold(values["latency_threshold"], 1, 30000, "响应时间阈值须在 1–30000 毫秒之间")
    if protocol in HTTP_PROTOCOLS:
        status_min = int(values.get("status_min", "200"))
        status_max = int(values.get("status_max", "299"))
        if not 200 <= status_min <= status_max <= 599:
            raise ValueError("HTTP 状态码范围须在 200–599 之间，且起始码不能大于结束码")
    interval, failures, recovery = check_timing(values)
    server, service = get_target({"kind": kind, "asset_id": asset_id})
    if not server:
        raise ValueError("资产或关联服务器不存在")
    ai_enabled = values.get("ai") == "on"
    auto_pin = ""
    if values.get("auto") == "on":
        command = restart_command(service)
        if not service or not SYSTEMD_RESTART.fullmatch(command):
            raise ValueError("自动修复要求服务台账已登记标准 systemd 重启命令")
        auto_pin = restart_pin(server, command)
    return (kind, asset_id, protocol, port, path, interval, failures, recovery,
            ai_enabled, values.get("notify") == "on", auto_pin, threshold, status_min, status_max)


def read_threshold(value, minimum, maximum, message):
    try:
        threshold = float(value)
    except ValueError:
        raise ValueError(message) from None
    if not minimum <= threshold <= maximum:
        raise ValueError(message)
    return threshold


def disk_path(values):
    path = values.get("disk_path", "").strip()
    if path and (not path.startswith("/") or len(path) > 200 or not path.isprintable()):
        raise ValueError("请输入文件系统的绝对路径，长度最多 200 字符")
    return path


def check_timing(values):
    interval, failures, recovery = (int(values.get(field, "")) for field in ("interval", "failures", "recovery"))
    if not 10 <= interval <= 3600 or not 1 <= failures <= 10 or not 1 <= recovery <= 10:
        raise ValueError("间隔须在 10–3600 秒之间，连续次数须在 1–10 之间")
    return interval, failures, recovery


def toggle_check(kind, check_id):
    with db(write=True) as conn:
        check = conn.execute("SELECT * FROM monitor_checks WHERE id=? AND kind=? AND retired=0", (check_id, kind)).fetchone()
        if not check:
            raise ValueError("监控配置不存在")
        set_check_enabled(conn, check, not check["enabled"])


def set_server_paused(server_id, paused):
    with db(write=True) as conn:
        checks = conn.execute("SELECT * FROM monitor_checks WHERE kind='server' AND asset_id=? AND retired=0",
                              (server_id,)).fetchall()
        if not checks or not conn.execute("SELECT 1 FROM servers WHERE id=?", (server_id,)).fetchone():
            raise ValueError("服务器监控不存在")
        if paused:
            conn.execute("INSERT OR IGNORE INTO monitor_paused_servers(server_id) VALUES(?)", (server_id,))
        else:
            conn.execute("DELETE FROM monitor_paused_servers WHERE server_id=?", (server_id,))
        for check in checks:
            set_check_enabled(conn, check, not paused)


def set_check_enabled(conn, check, enabled):
    if check["enabled"] == enabled:
        return
    incident = conn.execute("SELECT * FROM monitor_incidents WHERE check_id=? AND closed_at IS NULL",
                            (check["id"],)).fetchone()
    if incident and incident["status"] == "repairing":
        raise ValueError("修复正在执行，请等待命令结束")
    conn.execute("""UPDATE monitor_checks SET enabled=?, next_probe=0, revision=revision+1,
                    failures=0, successes=0, ok=NULL, last_probe=NULL, detail='' WHERE id=?""", (enabled, check["id"]))
    if incident and enabled:
        conn.execute("UPDATE monitor_incidents SET reminder_at=? WHERE id=?", (time.time(), incident["id"]))
        add_event(conn, incident["id"], "恢复监控", "重置探测计数并继续检查。")
    elif incident:
        cancel_pending_reminders(conn, incident["id"])
        if incident["status"] in {"queued", "diagnosing", "repair_queued"}:
            conn.execute("UPDATE monitor_incidents SET status='pending' WHERE id=?", (incident["id"],))
            announce(conn, check, incident, "监控已暂停，故障仍需处理。")
        add_event(conn, incident["id"], "暂停监控", "故障保留在待办，恢复监控后继续检查。")


def ssh_session(server, decrypt_credentials):
    ssh = create_ssh_client()
    try:
        credentials = decrypt_credentials(config.load_aes_key(), server)
        connect_ssh(ssh, server["ip"], server["port"], server["username"], timeout=5,
                    password=credentials.get("password"), private_key=credentials.get("private_key"),
                    key_passphrase=credentials.get("key_passphrase"))
        return ssh
    except Exception:
        ssh.close()
        raise


def resource_usage(ssh, protocol, path):
    if protocol == "cpu":
        code, output = remote_command(ssh, "head -n 1 /proc/stat; sleep 1; head -n 1 /proc/stat",
                                      output_limit=4096)
        return (parse_proc_cpu(output) if code == 0 else None), ""
    if protocol == "memory":
        code, output = remote_command(ssh, "cat /proc/meminfo", output_limit=4096)
        valid = re.search(r"^MemTotal:\s*[1-9]\d*", output, re.MULTILINE) and re.search(
            r"^Mem(?:Available|Free):\s*\d+", output, re.MULTILINE)
        return (parse_mem(output) if code == 0 and valid else None), ""
    command = f"LC_ALL=C df -P -- {shlex.quote(path)}" if path else "LC_ALL=C df -P"
    code, output = remote_command(ssh, command, output_limit=65536)
    disks = parse_disks(output) if code == 0 else []
    peak = max(disks, key=lambda disk: disk["usage"], default=None)
    return (peak["usage"] if peak else None), f" ({peak['mount'] if peak else path or '所有文件系统'})"


def probe(check, decrypt_credentials):
    server, service = get_target(check)
    label = target_label(check, server, service)
    if not server:
        return ProbeResult(False, "台账资产或关联服务器不存在", label)
    protocol = check["protocol"]
    name = PROTOCOL_LABELS[protocol]
    threshold = check["threshold"]
    started = time.monotonic()
    try:
        if protocol in RESOURCE_LABELS:
            with closing(ssh_session(server, decrypt_credentials)) as ssh:
                usage, scope = resource_usage(ssh, protocol, check["path"])
            if usage is None:
                return ProbeResult(False, f"{name}{scope}采集失败，未取得有效读数", label)
            breached = usage >= threshold
            return ProbeResult(not breached, f"{name}{scope} {usage:g}% · 告警线 ≥ {threshold:g}%", label, breached)
        ok = True
        if protocol == "ssh":
            with closing(ssh_session(server, decrypt_credentials)):
                detail = "SSH 认证成功"
        elif protocol == "tcp":
            with socket.create_connection((server["ip"], check["port"]), timeout=5):
                detail = "TCP 连接成功"
        else:
            connection_type = http.client.HTTPSConnection if protocol == "https" else http.client.HTTPConnection
            with closing(connection_type(server["ip"], check["port"], timeout=5)) as connection:
                connection.request("GET", check["path"])
                with closing(connection.getresponse()) as response:
                    ok = check["status_min"] <= response.status <= check["status_max"]
                    detail = f"{name} {response.status}"
                    if not ok:
                        detail += f" · 预期 {check['status_min']}–{check['status_max']}"
        elapsed = round((time.monotonic() - started) * 1000, 2)
        detail += f" · {elapsed:g} ms"
        breached = ok and threshold is not None and elapsed >= threshold
        if breached:
            detail += f" · 达到告警线 ≥ {threshold:g} ms"
        return ProbeResult(ok and not breached, detail, label, breached)
    except Exception as exc:
        return ProbeResult(False, f"{name} 探测失败（{type(exc).__name__}）", label)


def close_incident(conn, check, incident, detail):
    cancel_pending_reminders(conn, incident["id"])
    conn.execute("UPDATE monitor_incidents SET status='closed', closed_at=?, latest=? WHERE id=?",
                 (time.time(), detail, incident["id"]))
    add_event(conn, incident["id"], "复检通过并归档",
              f"连续 {check['recovery_limit']} 次探测通过。最后一次结果：{detail}")
    if incident["announced"]:
        queue_message(conn, incident, "已恢复", detail, channels())


def record_probe(check, result):
    ok, detail, target = result[:3]
    threshold_alert = getattr(result, "threshold_alert", False)
    now = time.time()
    with db(write=True) as conn:
        fresh = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (check["id"],)).fetchone()
        if not fresh or not fresh["enabled"] or fresh["revision"] != check["revision"]:
            return
        failures = 0 if ok else fresh["failures"] + 1
        successes = fresh["successes"] + 1 if ok else 0
        conn.execute("""UPDATE monitor_checks SET ok=?, detail=?, next_probe=?, last_probe=?,
                        failures=?, successes=? WHERE id=?""",
                     (ok, detail, now + fresh["interval_seconds"], now, failures, successes, check["id"]))
        incident = conn.execute("SELECT * FROM monitor_incidents WHERE check_id=? AND closed_at IS NULL",
                                (check["id"],)).fetchone()
        if incident:
            conn.execute("UPDATE monitor_incidents SET latest=?, failures=failures+? WHERE id=?",
                         (detail, int(not ok), incident["id"]))
            if incident["status"] in {"repairing", "diagnosing", "queued"}:
                return
            verify_after = incident["verify_after"] or 0
            if ok and successes >= fresh["recovery_limit"] and now >= verify_after:
                close_incident(conn, fresh, incident, detail)
            elif incident["status"] == "verifying" and now >= verify_after and not ok:
                conn.execute("UPDATE monitor_incidents SET status='pending' WHERE id=?", (incident["id"],))
                add_event(conn, incident["id"], "复检失败", detail)
                announce(conn, fresh, incident, f"修复后复检失败。{detail}")
        elif not ok and failures >= fresh["failure_limit"]:
            rule = conn.execute("SELECT severity FROM monitor_rules WHERE id=?", (fresh["rule_id"],)).fetchone()
            severity = rule["severity"] if rule else ""
            new_id = conn.execute("""INSERT INTO monitor_incidents
                (check_id,target,status,opened_at,failures,latest,threshold_alert,severity)
                VALUES(?,?,'queued',?,?,?,?,?)""",
                                  (check["id"], target, now, failures, detail, threshold_alert, severity)).lastrowid
            add_event(conn, new_id, "阈值告警" if threshold_alert else "监控异常",
                      f"连续 {failures} 次检查异常。{detail}")


def remote_command(ssh, command, dispatched=None, timeout=12, output_limit=256):
    _, stdout, _ = ssh.exec_command(command, timeout=timeout)
    channel = stdout.channel
    try:
        if dispatched:
            dispatched()
        deadline = time.monotonic() + timeout
        output = b""
        while True:
            if channel.recv_ready():
                output = (output + channel.recv(4096))[:output_limit]
            if channel.recv_stderr_ready():
                channel.recv_stderr(4096)
            if channel.exit_status_ready():
                while channel.recv_ready():
                    output = (output + channel.recv(4096))[:output_limit]
                return channel.recv_exit_status(), output.decode("utf-8", "replace").strip()
            if time.monotonic() >= deadline:
                raise TimeoutError
            time.sleep(0.05)
    finally:
        channel.close()


def systemd_state(ssh, unit):
    _, output = remote_command(ssh, f"systemctl is-active {unit}")
    return output if output in SYSTEMD_STATES else "unknown"


def systemd_impact(ssh, unit):
    properties = ",".join((*REVERSE_DEPENDENCIES, "PropagatesStopTo"))
    code, output = remote_command(ssh, f"systemctl show --all --property={properties} {unit}")
    values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if code != 0 or not all(name in values for name in REVERSE_DEPENDENCIES):
        return "unknown"
    return "shared" if any(value.strip() for value in values.values()) else "isolated"


def collect_evidence(check, incident, server, service, decrypt_credentials):
    evidence = {
        "监控类型": check["protocol"], "触发时间": timestamp(incident["opened_at"]),
        "失败计数": incident["failures"], "探测结果": incident["latest"],
        "资产编号": check["asset_id"],
    }
    if not config.AI_MASK_IP:
        evidence["目标资产"] = incident["target"]
    if not server:
        return evidence
    if service:
        status = service.get("status")
        if status in {"运行中", "已停止", "已下线"}:
            evidence["服务台账状态"] = status
    with db() as conn:
        last_inspection = conn.execute("""SELECT created_at, ok, cpu, mem, disk FROM inspection_results
            WHERE server_ip=? ORDER BY id DESC LIMIT 1""", (server["ip"],)).fetchone()
        if last_inspection:
            evidence["最近巡检历史数据"] = last_inspection
        evidence["近期资源变更"] = conn.execute("""SELECT id, status, first_seen_at, last_seen_at
            FROM resource_change_events WHERE server_id=? ORDER BY id DESC LIMIT 5""", (server["id"],)).fetchall()
        if service:
            evidence["同主机独立监控"] = conn.execute("""SELECT protocol, ok, detail, last_probe
                FROM monitor_checks WHERE kind='server' AND asset_id=? AND enabled=1 AND last_probe IS NOT NULL
                ORDER BY last_probe DESC LIMIT 3""", (server["id"],)).fetchall()
            for entry in evidence["同主机独立监控"]:
                entry["last_probe"] = timestamp(entry["last_probe"])
    match = SYSTEMD_RESTART.fullmatch(restart_command(service))
    if check["kind"] == "server" and check["ai_enabled"] and config.AI_ENABLED:
        try:
            with closing(ssh_session(server, decrypt_credentials)) as ssh:
                for metric, label in RESOURCE_LABELS.items():
                    path = check["path"] if metric == check["protocol"] == "disk" else ""
                    usage, _ = resource_usage(ssh, metric, path)
                    if usage is not None:
                        evidence[f"当前{label}（%）"] = usage
        except Exception as exc:
            evidence["服务器取证失败"] = type(exc).__name__
    elif match:
        try:
            with closing(ssh_session(server, decrypt_credentials)) as ssh:
                evidence["systemd 状态"] = systemd_state(ssh, match[1])
                if check["auto_pin"] and evidence["systemd 状态"] in RESTARTABLE_STATES:
                    evidence["systemd 依赖评估"] = systemd_impact(ssh, match[1])
                code, output = remote_command(ssh, "systemctl show --property=Result,ExecMainCode,ExecMainStatus,NRestarts " + match[1])
                if code == 0:
                    properties = {}
                    for line in output.splitlines():
                        name, _, value = line.partition("=")
                        if name == "Result" and re.fullmatch(r"[a-z-]{1,32}", value):
                            properties[name] = value
                        if name in {"ExecMainCode", "ExecMainStatus", "NRestarts"} and value.isdecimal():
                            properties[name] = value
                    evidence["systemd 退出信息"] = properties
        except Exception as exc:
            evidence["systemd 取证失败"] = type(exc).__name__
    return evidence


def rule_diagnosis(check, incident, evidence):
    state = evidence.get("systemd 状态")
    stopped = state in RESTARTABLE_STATES
    if check["protocol"] in RESOURCE_LABELS:
        analysis = incident["latest"]
        plan = "出现高使用率时核对资源消耗与容量，采集失败时核对 SSH 连接和指标读取权限。"
    elif incident["threshold_alert"]:
        analysis = incident["latest"]
        plan = "检查服务请求耗时、依赖响应和近期负载变化。"
    elif stopped:
        analysis = f"探测异常，systemd 单元当前为 {state}。服务退出的原因待核实。"
        plan = "核对退出记录与业务影响，符合自动修复策略时尝试恢复已登记的服务。"
    elif check["protocol"] == "ssh":
        analysis = f"{incident['latest']}。当前证据只能确认 SSH 探测失败。"
        plan = "核对主机供电、网络、SSH 端口、主机指纹和凭据状态。"
    else:
        analysis = f"监控记录：{incident['latest']}。实际根因待核实。"
        plan = "核对监听端口、服务进程、近期变更和上游依赖。"
    return {"analysis": analysis, "plan": plan, "verification": f"同一探测连续通过 {check['recovery_limit']} 次。",
            "recommend_restart": stopped and not incident["threshold_alert"], "model": ai_service.TRADITIONAL_MODEL}


def peer_fault(conn, check, server):
    return conn.execute("""SELECT 1 FROM monitor_incidents i JOIN monitor_checks c ON c.id=i.check_id
        LEFT JOIN service_infos s ON c.kind='service' AND c.asset_id=s.id
        WHERE i.closed_at IS NULL AND c.enabled=1 AND c.ok=0
        AND ((c.kind='server' AND c.asset_id=?) OR (s.server_id=? AND c.asset_id<>?))
        LIMIT 1""", (server["id"], server["id"], check["asset_id"])).fetchone() is not None


def diagnose(incident, check, decrypt_credentials):
    server, service = get_target(check)
    evidence = collect_evidence(check, incident, server, service, decrypt_credentials)
    diagnosis = rule_diagnosis(check, incident, evidence)
    ai_ok = False
    if check["ai_enabled"] and config.AI_ENABLED:
        try:
            advice = ai_service.analyze_monitor_incident(incident["id"], evidence)
            diagnosis.update({"model": "AI 大模型", **advice})
            ai_ok = True
        except Exception as exc:
            diagnosis["service_status"] = f"大模型暂不可用（{type(exc).__name__}），已由传统运维规则完成诊断。"
    if incident["threshold_alert"]:
        diagnosis["recommend_restart"] = False
    command = restart_command(service)
    with db(write=True) as conn:
        current = conn.execute("SELECT * FROM monitor_incidents WHERE id=?", (incident["id"],)).fetchone()
        fresh = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (check["id"],)).fetchone()
        if current["status"] != "diagnosing" or fresh["revision"] != check["revision"] or not fresh["enabled"]:
            return
        conn.execute("UPDATE monitor_incidents SET evidence=?, diagnosis=?, diagnosis_source=? WHERE id=?",
                     (json.dumps(evidence, ensure_ascii=False), json.dumps(diagnosis, ensure_ascii=False),
                      "ai" if ai_ok else "rules", incident["id"]))
        add_event(conn, incident["id"], "AI 诊断完成" if ai_ok else "传统运维诊断完成",
                  diagnosis.get("service_status") or "已保存诊断依据、修复建议及复检条件。")
        reason = "该检查尚未授权自动修复。"
        if current["threshold_alert"]:
            reason = "指标达到告警阈值，请核对指标变化。"
        elif fresh["auto_pin"]:
            if not ai_ok:
                reason = "本次由传统运维规则完成诊断。"
            elif not ai_auto_repair_enabled(conn):
                reason = "系统自动修复开关已关闭。"
            elif (not server or not service or service.get("status") != "运行中"
                    or fresh["auto_pin"] != restart_pin(server, command)):
                reason = "台账目标、服务状态或登记命令不再满足自动修复条件。"
            elif (evidence.get("systemd 状态") not in RESTARTABLE_STATES or
                  diagnosis["recommend_restart"] is not True):
                reason = "诊断证据未支持重启已停止或失败的服务。"
            elif evidence.get("systemd 依赖评估") != "isolated" or peer_fault(conn, fresh, server):
                reason = "发现业务关联异常，或无法确认重启的影响范围。"
            elif fresh["ok"] != 0 or current["attempted"] or time.time() - current["opened_at"] >= 120:
                reason = "故障状态或自动处置时限已不满足执行条件。"
            else:
                reason = ""
        if fresh["successes"] >= fresh["recovery_limit"]:
            close_incident(conn, fresh, current, fresh["detail"])
        elif not reason:
            queue_repair(conn, current, server, command, "监控自动修复", auto=True)
        else:
            conn.execute("UPDATE monitor_incidents SET status='pending' WHERE id=?", (incident["id"],))
            add_event(conn, incident["id"], "自动修复评估", f"{reason} 已转入人工处理。")
            announce(conn, fresh, current, f"{reason}\n{current['latest']}")


def queue_repair(conn, incident, server, command, actor, auto=False):
    conn.execute("""UPDATE monitor_incidents SET status='repair_queued', command=?, server_id=?,
                    repair_pin=?, actor=?, auto=?, repair_after=? WHERE id=?""",
                 (command, server["id"], restart_pin(server, command), actor, auto, time.time(), incident["id"]))
    add_event(conn, incident["id"], "已提交修复", f"{'免确认' if auto else '人工确认'} · 服务器 #{server['id']} · {command}", actor)


def finish_repair(incident, check, status, message):
    now = time.time()
    with db(write=True) as conn:
        current = conn.execute("SELECT * FROM monitor_incidents WHERE id=?", (incident["id"],)).fetchone()
        if current["status"] not in {"diagnosing", "repairing"}:
            return
        verifying = status == "verifying"
        conn.execute("UPDATE monitor_incidents SET status=?, verify_after=? WHERE id=?",
                     (status, now + 10 if verifying else now, incident["id"]))
        if verifying:
            conn.execute("""UPDATE monitor_checks SET successes=0, next_probe=?, revision=revision+1
                            WHERE id=?""", (now + 10, check["id"]))
        add_event(conn, incident["id"], "进入复检" if verifying else "转人工处理", message, incident["actor"])
        if not verifying:
            announce(conn, check, current, message)


def repair(incident, check, decrypt_credentials):
    if incident["auto"]:
        with db() as conn:
            enabled = ai_auto_repair_enabled(conn)
        if not (enabled and config.AI_ENABLED and check["ai_enabled"] and incident["diagnosis_source"] == "ai"):
            finish_repair(incident, check, "pending", "自动修复已停用或缺少本次 AI 诊断，请人工核对。")
            return
    server, service = get_target(check)
    command = restart_command(service)
    match = SYSTEMD_RESTART.fullmatch(command)
    current_pin = restart_pin(server, command) if server else ""
    if (not server or not match or server["id"] != incident["server_id"] or command != incident["command"]
            or incident["repair_pin"] != current_pin
            or (incident["auto"] and (check["auto_pin"] != current_pin
                                     or service.get("status") != "运行中"))):
        finish_repair(incident, check, "pending", "目标或登记的修复命令已变更，请重新核对。")
        return
    result = probe(check, decrypt_credentials)
    if result[0]:
        finish_repair(incident, check, "verifying", "执行前探测已正常，开始观察恢复情况。")
        return
    if getattr(result, "threshold_alert", False):
        finish_repair(incident, check, "pending", "执行前探测仅发现指标超限，转人工核对。")
        return
    actual = "unknown"
    may_have_dispatched = False

    def dispatched():
        with db(write=True) as conn:
            add_event(conn, incident["id"], "已发送命令", f"{server['ip']} · {command}", incident["actor"])

    try:
        with closing(ssh_session(server, decrypt_credentials)) as ssh:
            if incident["auto"]:
                if systemd_state(ssh, match[1]) not in RESTARTABLE_STATES:
                    finish_repair(incident, check, "pending", "执行前核验服务已不处于停止或失败状态。")
                    return
                with db() as conn:
                    blocked = peer_fault(conn, check, server)
                if blocked or systemd_impact(ssh, match[1]) != "isolated":
                    finish_repair(incident, check, "pending", "执行前发现业务关联异常，或无法确认重启的影响范围。")
                    return
            with db(write=True) as conn:
                current = conn.execute("SELECT status, attempted FROM monitor_incidents WHERE id=?",
                                       (incident["id"],)).fetchone()
                if current["status"] != "repairing":
                    return
                fresh = conn.execute("SELECT enabled, revision FROM monitor_checks WHERE id=?", (check["id"],)).fetchone()
                if current["attempted"] or not fresh["enabled"] or fresh["revision"] != check["revision"]:
                    blocked_reason = "检查配置已变更或已有执行记录，请重新核对。"
                elif incident["auto"] and (not ai_auto_repair_enabled(conn) or not config.AI_ENABLED
                                          or time.time() - incident["opened_at"] >= 120):
                    blocked_reason = "自动修复已停用或处置窗口已过期。"
                elif incident["auto"] and conn.execute("""SELECT 1 FROM monitor_incidents i
                        JOIN monitor_checks c ON c.id=i.check_id WHERE i.attempted=1 AND i.id<>?
                        AND c.kind='service' AND c.asset_id=? AND i.repair_after>=? LIMIT 1""",
                        (incident["id"], check["asset_id"], time.time() - 900)).fetchone():
                    blocked_reason = "该服务处于修复冷却期，请人工核对。"
                    add_event(conn, incident["id"], "命中修复冷却期", "该服务最近 15 分钟已有一次修复尝试。")
                else:
                    conn.execute("UPDATE monitor_incidents SET attempted=1, repair_after=? WHERE id=?",
                                 (time.time(), incident["id"]))
                    may_have_dispatched = True
            if not may_have_dispatched:
                finish_repair(incident, check, "pending", blocked_reason)
                return
            started = time.monotonic()
            exit_code, _ = remote_command(ssh, command, dispatched, timeout=30)
            actual = "success" if exit_code == 0 else "failed"
            duration = time.monotonic() - started
            detail = (f"命令退出码 {exit_code}，耗时 {duration:.1f} 秒。" if exit_code >= 0
                      else "远端未返回退出码，执行结果待核对。")
            finish_repair(incident, check, "verifying" if exit_code == 0 else "pending", detail)
    except Exception as exc:
        stage = "命令执行结果待核对" if may_have_dispatched else "执行前连接或核验失败"
        detail = f"{stage}（{type(exc).__name__}）。"
        finish_repair(incident, check, "pending", detail)
    finally:
        if may_have_dispatched:
            models.record_operation_audit(incident["actor"], server, command, actual, error=detail if actual != "success" else "")


QUEUED_INCIDENT_SQL = """SELECT i.* FROM monitor_incidents i JOIN monitor_checks c ON c.id=i.check_id
    WHERE c.enabled=1 AND i.status=? ORDER BY i.id LIMIT 1"""


def tick_incidents(decrypt_credentials, queued_status):
    # Close the read connection before claiming, then recheck under the write lock.
    with db() as conn:
        if not conn.execute(QUEUED_INCIDENT_SQL, (queued_status,)).fetchone():
            return False
    with db(write=True) as conn:
        job = conn.execute(QUEUED_INCIDENT_SQL, (queued_status,)).fetchone()
        if not job:
            return False
        check = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (job["check_id"],)).fetchone()
        if job["status"] == "repair_queued" and job["auto"]:
            if not ai_auto_repair_enabled(conn) or not config.AI_ENABLED:
                handoff_auto_repair(conn, check, job, "自动修复已停用")
                return True
            if job["diagnosis_source"] != "ai":
                handoff_auto_repair(conn, check, job, "缺少本次 AI 诊断")
                return True
            if time.time() - job["opened_at"] >= 120:
                handoff_auto_repair(conn, check, job, "自动处置窗口已过期")
                return True
        state = "diagnosing" if job["status"] == "queued" else "repairing"
        conn.execute("UPDATE monitor_incidents SET status=? WHERE id=?", (state, job["id"]))
    try:
        if state == "diagnosing":
            diagnose(job, check, decrypt_credentials)
        else:
            repair(job, check, decrypt_credentials)
    except Exception as exc:
        LOG.exception("Incident %s worker failed", job["id"])
        finish_repair(job, check, "pending", f"后台任务中断（{type(exc).__name__}），请核对故障状态。")
    return True


EXPIRED_VERIFICATION_SQL = """SELECT i.*, c.notify FROM monitor_incidents i JOIN monitor_checks c ON c.id=i.check_id
    WHERE i.status='verifying' AND i.auto=1 AND
    i.verify_after + MAX(120, (c.recovery_limit - 1) * (c.interval_seconds + 10) + 15)<=?"""


def expire_auto_verification():
    now = time.time()
    with db() as conn:
        if not conn.execute(EXPIRED_VERIFICATION_SQL + " LIMIT 1", (now,)).fetchone():
            return
    with db(write=True) as conn:
        waiting = conn.execute(EXPIRED_VERIFICATION_SQL, (now,)).fetchall()
        for incident in waiting:
            conn.execute("UPDATE monitor_incidents SET status='pending' WHERE id=?", (incident["id"],))
            reason = f"自动修复复检超时，尚未确认恢复。{incident['latest']}"
            add_event(conn, incident["id"], "复检超时", reason)
            announce(conn, incident, incident, reason)


def send_notice(item):
    destination = channels().get(item["channel"])
    if not destination:
        raise ValueError("channel unavailable")
    if isinstance(destination, dict):
        settings = monitor_channels.settings(destination)
        fmt = destination["kind"]
        if fmt == "email":
            monitor_channels.deliver_email(settings, item)
            return
        url = settings["url"]
    else:
        url, fmt = destination
    message = item["message"]
    if fmt == "generic":
        payload = {"text": message, "incident_id": item["incident_id"], "delivery_id": item["id"]}
    elif fmt == "feishu":
        payload = {"msg_type": "text", "content": {"text": message}}
    else:
        payload = {"msgtype": "text", "text": {"content": message}}
    req = Request(url, data=json.dumps(payload, ensure_ascii=False).encode(),
                  headers={"Content-Type": "application/json"}, method="POST")
    try:
        with build_opener(NoRedirect()).open(req, timeout=5) as response:
            if fmt != "generic":
                result = json.loads(response.read(8192))
                code = result.get("errcode", result.get("code", result.get("StatusCode")))
                if code != 0:
                    raise ValueError("destination rejected notification")
    except HTTPError as exc:
        exc.close()
        raise


DUE_REMINDERS_SQL = """SELECT i.id, i.target, i.severity, i.opened_at, i.latest
    FROM monitor_incidents i JOIN monitor_checks c ON c.id=i.check_id
    JOIN monitor_reminder_settings r ON r.severity=i.severity
    WHERE r.interval_minutes>0 AND i.closed_at IS NULL AND i.announced=1
      AND c.notify=1 AND c.enabled=1 AND c.retired=0
      AND COALESCE(i.reminder_at, i.opened_at)+60*r.interval_minutes<=?
    ORDER BY COALESCE(i.reminder_at, i.opened_at)+60*r.interval_minutes, i.id LIMIT ?"""


def queue_due_reminders(now):
    with db() as conn:
        if not conn.execute(DUE_REMINDERS_SQL, (now, 1)).fetchone():
            return
    with db(write=True) as conn:
        destinations = channels().keys()
        if not destinations:
            return
        for incident in conn.execute(DUE_REMINDERS_SQL, (now, 50)).fetchall():
            queued = {row["channel"] for row in conn.execute(
                "SELECT DISTINCT channel FROM monitor_delivery WHERE incident_id=? AND state='queued'", (incident["id"],))}
            conn.execute("UPDATE monitor_incidents SET reminder_at=? WHERE id=?", (now, incident["id"]))
            eligible = destinations - queued
            if eligible:
                elapsed = int(max(0, now - incident["opened_at"]) // 60)
                hours, minutes = divmod(elapsed, 60)
                duration = f"{hours} 小时 {minutes} 分钟" if hours else f"{minutes} 分钟"
                detail = f"故障已持续 {duration}，尚未恢复。\n最新读数：{incident['latest']}"
                queue_message(conn, incident, "重复提醒", detail, sorted(eligible), reminder=True)


def tick_notifications():
    expire_auto_verification()
    if not channels():
        return False
    now = time.time()
    queue_due_reminders(now)
    with db() as conn:
        item = conn.execute("""SELECT d.* FROM monitor_delivery d
            WHERE d.state='queued' AND d.next_attempt<=? AND NOT EXISTS (
                SELECT 1 FROM monitor_delivery p WHERE p.incident_id=d.incident_id
                AND p.channel=d.channel AND p.id<d.id AND p.state='queued'
            ) ORDER BY d.id LIMIT 1""", (now,)).fetchone()
    if not item:
        return False
    attempts = item["attempts"] + 1
    try:
        send_notice(item)
        state = "sent"
    except Exception as exc:
        LOG.warning("Monitor delivery %s attempt %s failed (%s)", item["id"], attempts, type(exc).__name__)
        state = "failed" if attempts >= 4 else "queued"
    with db(write=True) as conn:
        conn.execute("UPDATE monitor_delivery SET state=?, attempts=?, next_attempt=? WHERE id=? AND state='queued'",
                     (state, attempts, time.time() + 10 * 2 ** attempts, item["id"]))
    return True


def start(decrypt_credentials):
    with db(write=True) as conn:
        conn.execute("UPDATE monitor_incidents SET status='queued' WHERE status='diagnosing'")
        for incident in conn.execute("SELECT * FROM monitor_incidents WHERE status='repairing'").fetchall():
            conn.execute("UPDATE monitor_incidents SET status='pending', attempted=1 WHERE id=?", (incident["id"],))
            check = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (incident["check_id"],)).fetchone()
            add_event(conn, incident["id"], "执行中断", "应用重启前的执行结果未知，请先核对目标状态。")
            announce(conn, check, incident, "应用重启前的执行结果未知，请人工核对。")

    def probe_and_record(check):
        try:
            record_probe(check, probe(check, decrypt_credentials))
        except Exception:
            LOG.exception("Monitor check %s failed", check["id"])

    def probes():
        with ThreadPoolExecutor(max_workers=8, thread_name_prefix="monitor-check") as pool:
            while True:
                try:
                    with db() as conn:
                        pending = conn.execute("""SELECT * FROM monitor_checks WHERE enabled=1
                            AND next_probe<=? ORDER BY next_probe LIMIT 8""", (time.time(),)).fetchall()
                    list(pool.map(probe_and_record, pending))
                except Exception:
                    LOG.exception("Monitor probe loop failed")
                time.sleep(1)

    def work(tick):
        while True:
            try:
                if tick():
                    continue
            except Exception:
                LOG.exception("Monitor worker loop failed")
            time.sleep(1)

    threading.Thread(target=probes, name="monitor-probes", daemon=True).start()
    for name, tick in (("monitor-diagnosis", lambda: tick_incidents(decrypt_credentials, "queued")),
                       ("monitor-repair", lambda: tick_incidents(decrypt_credentials, "repair_queued")),
                       ("monitor-notices", tick_notifications)):
        threading.Thread(target=work, args=(tick,), name=name, daemon=True).start()


def pending_count():
    with db() as conn:
        return conn.execute("SELECT COUNT(*) AS total FROM monitor_incidents WHERE status='pending'").fetchone()["total"]


def read_incidents(page, pending_only=False):
    with db() as conn:
        return conn.execute("""SELECT i.*, c.kind FROM monitor_incidents i JOIN monitor_checks c ON c.id=i.check_id
            WHERE (?=0 OR i.status='pending')
            ORDER BY (i.status='pending') DESC, (i.closed_at IS NULL) DESC, i.id DESC LIMIT 51 OFFSET ?""",
                            (pending_only, (page - 1) * 50)).fetchall()


def incident_detail(incident_id):
    with db() as conn:
        incident = conn.execute("SELECT * FROM monitor_incidents WHERE id=?", (incident_id,)).fetchone()
        if not incident:
            return None
        check = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (incident["check_id"],)).fetchone()
        events = conn.execute("SELECT * FROM monitor_events WHERE incident_id=? ORDER BY id",
                              (incident_id,)).fetchall()
        deliveries = conn.execute("""SELECT COALESCE(c.name, CASE WHEN d.channel LIKE 'db:%'
                THEN '已删除渠道' ELSE d.channel END) AS channel, d.state, d.attempts, d.is_reminder
            FROM monitor_delivery d LEFT JOIN monitor_notification_channels c ON d.channel='db:' || c.id
            WHERE d.incident_id=? ORDER BY d.id""", (incident_id,)).fetchall()
    server, service = get_target(check)
    command = restart_command(service)
    can_repair = (incident["status"] == "pending" and check["enabled"] and not incident["attempted"]
                  and not incident["threshold_alert"]
                  and server and SYSTEMD_RESTART.fullmatch(command))
    return {"incident": incident, "check": check, "events": events, "deliveries": deliveries,
            "evidence": json.loads(incident["evidence"]), "diagnosis": json.loads(incident["diagnosis"]),
            "repair_command": command if can_repair else "",
            "repair_target": server["ip"] if can_repair else "",
            "confirmation": restart_pin(server, command) if can_repair else ""}


def incident_chat_draft(detail):
    incident, check = detail["incident"], detail["check"]
    diagnosis, evidence = detail["diagnosis"], detail["evidence"]
    target = f"{'服务' if check['kind'] == 'service' else '服务器'} #{check['asset_id']}"
    if not config.AI_MASK_IP:
        target += f"（{incident['target']}）"
    lines = [
        f"请继续排查监控故障 #{incident['id']}，说明原因、下一步及复检方法。",
        f"最新报错：{incident['latest']}",
        f"监控目标：{target}",
        f"状态：{STATUS[incident['status']]}｜探测：{check['protocol'].upper()}｜累计失败：{incident['failures']} 次",
        f"首次触发：{timestamp(incident['opened_at'])}",
    ]
    for key in ("systemd 状态", "systemd 取证失败", "systemd 退出信息", "最近巡检历史数据"):
        if key in evidence:
            lines.append(f"{key}：{json.dumps(evidence[key], ensure_ascii=False)}")
    for key, label in (("analysis", "已有分析"), ("plan", "已有方案"), ("verification", "复检条件")):
        if diagnosis.get(key):
            lines.append(f"{label}：{diagnosis[key][:500]}")
    for event in [row for row in detail["events"] if row["label"] in {
        "监控异常", "自动修复评估", "转人工处理", "进入复检", "复检失败", "复检超时", "复检通过并归档",
    }][-6:]:
        lines.append(f"{timestamp(event['at'])} {event['label']}：{event['detail'][:200]}")
    draft = "\n".join(lines)
    if config.AI_MASK_IP:
        server, _ = get_target(check)
        if server and server.get("ip"):
            draft = draft.replace(server["ip"], "[IP 已隐藏]")
        draft = re.sub(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", "[IP 已隐藏]", draft)
    limit = config.AI_INPUT_MAX_CHARS
    encoded = draft.encode("utf-16-le")
    if len(encoded) > 2 * limit:
        draft = encoded[:2 * (limit - 1)].decode("utf-16-le", errors="ignore").rstrip() + "…"
    return draft


def incident_action(incident_id, action, values, actor):
    with db(write=True) as conn:
        incident = conn.execute("SELECT * FROM monitor_incidents WHERE id=?", (incident_id,)).fetchone()
        if not incident:
            raise ValueError("故障记录不存在")
        check = conn.execute("SELECT * FROM monitor_checks WHERE id=?", (incident["check_id"],)).fetchone()
        if action == "dismiss" and not check["enabled"] and not incident["closed_at"]:
            reason = (values.get("process") or "").strip()
            if not reason or len(reason) > 4000:
                raise ValueError("请填写终止原因")
            cancel_pending_reminders(conn, incident_id)
            conn.execute("UPDATE monitor_incidents SET status='dismissed',closed_at=? WHERE id=?", (time.time(), incident_id))
            add_event(conn, incident_id, "人工终止", reason, actor)
            if incident["announced"]:
                queue_message(conn, incident, "已终止", "监控已暂停，故障由值班员终止。", channels())
            return
        if action == "notes":
            root_cause = (values.get("root_cause") or "").strip()
            process = (values.get("process") or "").strip()
            command = (values.get("command") or "").strip()
            if not any((root_cause, process, command)) or len(root_cause) > 1000 or len(process) > 4000 or len(command) > 2000:
                raise ValueError("请填写处置记录，并检查字段长度")
            if root_cause:
                conn.execute("UPDATE monitor_incidents SET root_cause=? WHERE id=?", (root_cause, incident_id))
            detail = "\n".join(f"{label}：{value}" for label, value in
                               (("根因", root_cause), ("过程", process), ("实际命令", command)) if value)
            add_event(conn, incident_id, "人工补录", detail, actor)
            return
        if not check["enabled"] or incident["status"] != "pending":
            raise ValueError("当前故障状态不支持此操作")
        if action == "restart":
            server, service = get_target(check)
            command = restart_command(service)
            if incident["attempted"] or incident["threshold_alert"] or not server or not SYSTEMD_RESTART.fullmatch(command):
                raise ValueError("请核对既有尝试及服务台账后通过人工方式处置")
            if values.get("confirmation") != restart_pin(server, command):
                raise ValueError("目标信息已变更，请刷新并重新确认")
            queue_repair(conn, incident, server, command, actor)
        elif action == "retry_ai" and not incident["attempted"]:
            conn.execute("UPDATE monitor_incidents SET status='queued' WHERE id=?", (incident_id,))
            add_event(conn, incident_id, "重新提交诊断", "将重新采集证据并应用当前诊断策略。", actor)
        elif action == "verify":
            conn.execute("UPDATE monitor_incidents SET status='verifying', verify_after=? WHERE id=?",
                         (time.time(), incident_id))
            conn.execute("UPDATE monitor_checks SET next_probe=0, successes=0, revision=revision+1 WHERE id=?",
                         (check["id"],))
            add_event(conn, incident_id, "人工发起复检", "已重置连续成功计数。", actor)
        else:
            raise ValueError("当前故障状态不支持此操作")

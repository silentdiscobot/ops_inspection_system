"""Read-only database probes and evidence-based backup checks."""
import fnmatch
import json
import os
from pathlib import Path, PurePosixPath
import re
import ssl
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone


SCHEMA = """
CREATE TABLE IF NOT EXISTS database_instances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    engine TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT NOT NULL,
    enc_password TEXT NOT NULL,
    config TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    UNIQUE(engine, host, port)
);
CREATE TABLE IF NOT EXISTS inspection_database_results (
    run_id TEXT NOT NULL REFERENCES inspection_runs(run_id) ON DELETE CASCADE,
    instance_id INTEGER NOT NULL,
    result TEXT NOT NULL,
    PRIMARY KEY(run_id, instance_id)
);
"""


def result(item, state, detail):
    return {"item": item, "state": state, "detail": re.sub(r"[\x00-\x1f\x7f]", " ", str(detail))[:700]}


def query(connection, sql):
    cursor = connection.cursor()
    try:
        cursor.execute(sql)
        return [dict(zip([col[0].lower() for col in cursor.description], row))
                for row in cursor.fetchmany(100)]
    finally:
        cursor.close()


def metric(checks, item, collect):
    try:
        state, detail = collect()
        checks.append(result(item, state, detail))
    except Exception:
        checks.append(result(item, "未知", "查询失败，检查视图权限与版本兼容性"))


def connections(current, active, limit, config):
    percent = 100 * int(current) / int(limit)
    state = ("严重" if percent >= config["critical"] else
             "预警" if percent >= config["warning"] else "正常")
    return state, f"当前 {current} / {limit}，活跃 {active}，占用 {percent:.1f}%"


def instance_runtime(started_at, uptime_seconds):
    if isinstance(started_at, datetime):
        date = started_at.strftime("%Y年%m月%d日 %H时%M分%S秒")
    elif started_at:
        date = datetime.fromisoformat(str(started_at)).strftime("%Y年%m月%d日 %H时%M分%S秒")
    else:
        date = "未知"
    seconds = int(uptime_seconds) if uptime_seconds is not None else -1
    if seconds < 0:
        return f"启动时间 {date}"
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"启动时间 {date} · 已运行 {days}天{hours}小时{minutes}分{seconds}秒"


def binlog_status(value):
    return {"1": "开启", "ON": "开启", "TRUE": "开启",
            "0": "关闭", "OFF": "关闭", "FALSE": "关闭"}.get(str(value).strip().upper())


def mysql_health(connection, checks, config):
    def status():
        row = query(connection, "SELECT VERSION() version, @@read_only read_only, @@server_uuid instance_id")[0]
        uptime = int(query(connection, "SHOW GLOBAL STATUS LIKE 'Uptime'")[0]["value"])
        started_at = (datetime.now(timezone.utc) - timedelta(seconds=uptime)).astimezone()
        access = "只读" if int(row["read_only"]) else "可写"
        return "正常", (f"正常运行 · {instance_runtime(started_at, uptime)}"
                      f" · 版本 {row['version']} · {access} · 实例 {row['instance_id']}")

    def sessions():
        rows = query(connection, "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running')")
        values = {row["variable_name"].lower(): row["value"] for row in rows}
        limit = query(connection, "SELECT @@max_connections n")[0]["n"]
        return connections(values["threads_connected"], values["threads_running"], limit, config)

    def locks():
        row = query(connection, "SELECT COALESCE(MAX(TIMESTAMPDIFF(SECOND, trx_started, NOW())),0) oldest,"
                    " COALESCE(MAX(TIMESTAMPDIFF(SECOND, trx_wait_started, NOW())),0) waiting"
                    " FROM information_schema.innodb_trx")[0]
        waiting = int(row["waiting"])
        return ("严重" if waiting >= 120 else "预警" if waiting >= 30 else "正常",
                f"最长事务 {row['oldest']} 秒，最长锁等待 {waiting} 秒")

    def replication():
        version = connection.get_server_info().split("-", 1)[0].split(".")
        sql = "SHOW REPLICA STATUS" if tuple(map(int, version[:3])) >= (8, 0, 22) else "SHOW SLAVE STATUS"
        rows = query(connection, sql)
        if not rows:
            return "严重", "配置为副本，未发现复制通道"
        stopped = sum((row.get("replica_io_running") or row.get("slave_io_running")) != "Yes"
                      or (row.get("replica_sql_running") or row.get("slave_sql_running")) != "Yes" for row in rows)
        delays = [row.get("seconds_behind_source", row.get("seconds_behind_master")) for row in rows]
        known = [int(lag) for lag in delays if lag is not None]
        excess = [max(0, int(lag) - int(row.get("sql_delay") or 0))
                  for row, lag in zip(rows, delays) if lag is not None]
        worst = max(excess, default=0)
        state = ("严重" if stopped or worst >= 120 else "预警" if worst >= 30 else
                 "未知" if len(known) != len(rows) else "正常")
        delay = f"{max(known)} 秒" if known else "未知"
        return state, f"复制通道 {len(rows)}，线程异常 {stopped}，已知最大延迟 {delay}，未知 {len(rows)-len(known)}"

    metric(checks, "实例状态", status)
    metric(checks, "连接占用", sessions)
    metric(checks, "事务与锁", locks)
    def binlog():
        status = binlog_status(query(connection, "SELECT @@log_bin enabled")[0]["enabled"])
        return ("已采集", status) if status else ("未知", "未能确认 binlog 开关状态")

    metric(checks, "binlog", binlog)
    if config["replica"]:
        metric(checks, "复制状态", replication)


def dm_health(connection, checks, config):
    def status():
        row = query(connection, "SELECT INSTANCE_NAME, SVR_VERSION, STATUS$, MODE$, START_TIME,"
                    " DATEDIFF(SECOND, START_TIME, SYSDATE) UPTIME_SECONDS FROM V$INSTANCE")[0]
        is_open = row["status$"] == "OPEN"
        label = "正常运行" if is_open else f"运行异常（{row['status$']}）"
        return ("正常" if is_open else "严重",
                f"{label} · {instance_runtime(row['start_time'], row['uptime_seconds'])}"
                f" · {row['instance_name']} · {row['svr_version']} · {row['mode$']}")

    def sessions():
        row = query(connection, "SELECT COUNT(*) TOTAL, SUM(CASE WHEN STATE='ACTIVE' THEN 1 ELSE 0 END) ACTIVE_COUNT"
                    " FROM V$SESSIONS")[0]
        limit = query(connection, "SELECT SF_GET_PARA_VALUE(2,'MAX_SESSIONS') N FROM DUAL")[0]["n"]
        return connections(row["total"], row["active_count"], limit, config)

    def tablespaces():
        rows = query(connection, """
            SELECT d.tablespace_name, d.allocated, COALESCE(f.free_bytes, 0) free_bytes
            FROM (SELECT tablespace_name, SUM(bytes) allocated FROM DBA_DATA_FILES GROUP BY tablespace_name) d
            LEFT JOIN (SELECT tablespace_name, SUM(bytes) free_bytes FROM DBA_FREE_SPACE GROUP BY tablespace_name) f
            ON d.tablespace_name=f.tablespace_name ORDER BY d.tablespace_name
        """)
        if not rows:
            return "未知", "未读到表空间容量"
        usages = sorted(((100 * (row["allocated"] - row["free_bytes"]) / row["allocated"], row["tablespace_name"])
                         for row in rows if row["allocated"] > 0), reverse=True)
        if not usages:
            return "未知", "未读到表空间已分配容量"
        state = "严重" if usages[0][0] >= 90 else "预警" if usages[0][0] >= 80 else "正常"
        return state, f"已分配容量使用率（最高 5 项，共采集 {len(usages)} 项） " + "，".join(
            f"{name} {percent:.1f}%" for percent, name in usages[:5])

    metric(checks, "实例状态", status)
    metric(checks, "会话占用", sessions)
    def transaction_waits():
        waiting = int(query(connection, "SELECT COUNT(*) N FROM V$TRXWAIT")[0]["n"])
        return ("预警" if waiting else "正常"), f"当前等待 {waiting} 条"

    metric(checks, "事务等待", transaction_waits)
    metric(checks, "表空间状态", lambda: ("已采集", "，".join(
        f"{row['name']}={row['status$']}" for row in query(connection, "SELECT NAME, STATUS$ FROM V$TABLESPACE"))))
    metric(checks, "表空间容量", tablespaces)


def mysql_tls_context(ca_pem="", ca_only=False, ca_file=None):
    """Build the TLS context explicitly so PyMySQL preserves hostname checks."""
    if ca_pem:
        if len(ca_pem) > 65536 or not re.fullmatch(
            r"(?:\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+",
            ca_pem,
        ):
            raise ValueError("请填写有效的 PEM 格式 CA 证书")
        return _mysql_ssl_context(ca_pem, ca_only)
    if ca_only:
        raise ValueError("仅校验 CA 模式需要此实例的专用 CA 证书")
    return ssl.create_default_context(cafile=ca_file)


def _mysql_ssl_context(ca_pem, ca_only):
    try:
        context = ssl.create_default_context(cadata=ca_pem)
    except ssl.SSLError as exc:
        raise ValueError("无法读取 CA 证书，请核对 PEM 内容") from exc
    if ca_only:
        context.check_hostname = False
        # Legacy MySQL-generated CAs may omit extensions enforced by STRICT.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


def connect_mysql(instance, password):
    import pymysql
    from pymysql.constants import CLIENT

    class TLSConnection(pymysql.connections.Connection):
        def _request_authentication(self):
            # PyMySQL 1.1.2 can continue authentication if the server omits CLIENT.SSL.
            if not self.server_capabilities & CLIENT.SSL:
                raise pymysql.err.OperationalError(2026, "TLS is required")
            return super()._request_authentication()

    options = dict(host=instance["host"], port=instance["port"], user=instance["username"],
                   password=password, connect_timeout=5, read_timeout=5, write_timeout=5, autocommit=True)
    if instance["config"]["mysql_tls"]:
        config = instance["config"]
        context = mysql_tls_context(config.get("mysql_tls_ca", ""), config.get("mysql_tls_ca_only", False),
                                    os.getenv("OPS_DATABASE_MYSQL_CA"))
        return TLSConnection(**options, ssl=context)
    return pymysql.connect(**options, ssl_disabled=True)


def database_connection_error(exc, engine):
    cause = getattr(exc, "original_exception", None) or exc.__cause__ or exc
    if isinstance(cause, ssl.SSLCertVerificationError):
        if cause.verify_code in {62, 64}:
            return "MySQL TLS 证书与连接地址不匹配，请使用证书包含的名称或地址"
        if cause.verify_code in {9, 10}:
            return "MySQL TLS 证书尚未生效或已过期，请检查证书有效期"
        return "已连到 MySQL，但 TLS 证书未通过信任校验。请在实例的高级选项中配置可信的 CA 证书"
    if isinstance(cause, FileNotFoundError) and engine == "mysql":
        return "MySQL CA 文件无法读取，请检查 OPS_DATABASE_MYSQL_CA 设置"
    if isinstance(cause, ssl.SSLError):
        return "MySQL TLS 握手失败，请检查服务端 TLS 协议及证书配置"
    code = exc.args[0] if exc.args and type(exc.args[0]) is int else None
    if engine == "mysql":
        if code == 1045:
            return "MySQL 拒绝认证，请核对巡检账号、密码和账号允许的连接来源"
        if code == 1130:
            return "MySQL 拒绝当前巡检服务地址，请核对账号允许的连接来源"
        if code == 2026:
            return "MySQL 服务未提供所需的 TLS，请检查服务端 TLS 配置"
        if code == 2003 and isinstance(cause, TimeoutError):
            return "连接 MySQL 超时，请从巡检服务器检查目标地址和端口"
        if code == 2003 and isinstance(cause, ConnectionRefusedError):
            return "MySQL 端口拒绝连接，请核对监听地址和端口"
        if code == 2013:
            return "已接触目标服务，但 MySQL 握手中断，请核对端口和数据库服务日志"
    return "数据库连接失败，请检查网络、认证和连接配置"


def collect_database(instance, password, health, backup, connection_only=False):
    checks = []
    started = time.monotonic()
    try:
        if instance["engine"] == "mysql":
            connection = connect_mysql(instance, password)
        else:
            import dmPython
            connection = dmPython.connect(user=instance["username"], password=password,
                                          server=instance["host"], port=instance["port"])
    except ImportError:
        return [result("数据库采集", "未知", "平台缺少数据库驱动或驱动运行库")]
    except Exception as exc:
        return [result("数据库连接", "未知", database_connection_error(exc, instance["engine"]))]
    try:
        if health or connection_only:
            connect_ms = round(1000 * (time.monotonic() - started))
            probe_sql = "SELECT 1" if instance["engine"] == "mysql" else "SELECT 1 FROM DUAL"

            def probe():
                began = time.monotonic()
                query(connection, probe_sql)
                return "正常", f"连接 {connect_ms} ms，查询 {round(1000 * (time.monotonic() - began))} ms"

            metric(checks, "数据库可用性", probe)
            if connection_only:
                return checks
            collect = mysql_health if instance["engine"] == "mysql" else dm_health
            collect(connection, checks, instance["config"])
        if backup and instance["engine"] == "dm":
            def history():
                rows = query(connection, "SELECT TOP 1 STATUS, END_TIME FROM V$BACKUP_HISTORY ORDER BY END_TIME DESC")
                if not rows:
                    return "未知", "可见历史中暂无记录"
                row = rows[0]
                status = str(row["status"]).strip()
                return ({"1": "正常", "0": "预警"}.get(status, "未知"),
                        f"结束 {row['end_time']}，状态 {status}（1 成功，0 失败）")

            metric(checks, "达梦近期备份任务", history)
    finally:
        connection.close()
    return checks


def checked_time(value):
    value = datetime.fromisoformat(value)
    if value.tzinfo is None or value > datetime.now(timezone.utc):
        raise ValueError("备份时间必须带时区且不能晚于当前时间")
    return value


def inspect_storage(sftp, instance):
    config = instance["config"]
    folder = config["backup_dir"]
    if not config["manifest"]:
        deadline = time.monotonic() + 8
        latest = None
        for count, entry in enumerate(sftp.listdir_iter(folder, read_aheads=1), 1):
            if count > 5000 or time.monotonic() > deadline:
                return [result("备份产物", "未知", "目录扫描达到限制，请配置备份清单")]
            if stat.S_ISREG(entry.st_mode or 0) and fnmatch.fnmatchcase(entry.filename, config["pattern"]):
                if latest is None or entry.st_mtime > latest.st_mtime:
                    latest = entry
        if latest is None:
            return [result("备份产物", "严重", "配置目录内无匹配文件"),
                    result("恢复覆盖", "未知", "缺少备份清单")]
        age = (time.time() - latest.st_mtime) / 3600
        state = "严重" if latest.st_size <= 0 else "预警" if age > config["max_age"] else "已采集"
        return [result("备份产物", state, f"{latest.filename}，{latest.st_size} 字节，文件修改时间距今 {age:.1f} 小时"),
                result("恢复覆盖", "未知", "缺少备份清单"), result("完整性", "未验证", "仅检查文件元数据")]

    with sftp.open(str(PurePosixPath(folder) / config["manifest"]), "rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("清单超限")
    manifest = json.loads(data)
    if manifest["instance"] != config["backup_identity"]:
        return [result("备份清单", "严重", "清单实例标识与配置不符")]
    if manifest["status"] == "failed":
        return [result("备份任务", "预警", "最近一次任务失败"), result("恢复覆盖", "未知", "清单缺少上一份有效备份")]
    if manifest["status"] != "success":
        raise ValueError("无效任务状态")
    completed = checked_time(manifest["completed_at"])
    checks = [result("备份任务", "已采集", f"最近一次成功结束于 {completed.isoformat()}")]
    files = manifest["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= 32:
        raise ValueError("无效备份文件清单")
    deadline = time.monotonic() + 8
    for file in files:
        if time.monotonic() > deadline:
            raise TimeoutError("超出文件核查时限")
        name, size = file["name"], file["size"]
        if not isinstance(name, str) or not name or "\\" in name:
            raise ValueError("无效备份文件名")
        relative = PurePosixPath(name)
        if relative.is_absolute() or not relative.parts or ".." in relative.parts:
            raise ValueError("无效备份文件名")
        if type(size) is not int or size <= 0:
            raise ValueError("无效备份文件大小")
        try:
            path = PurePosixPath(folder) / relative
            if not PurePosixPath(sftp.normalize(str(path.parent))).is_relative_to(
                    PurePosixPath(sftp.normalize(folder))):
                raise ValueError("备份文件超出配置目录")
            info = sftp.lstat(str(path))
        except FileNotFoundError:
            checks.append(result("备份产物", "严重", f"{name} 缺失"))
            continue
        if not stat.S_ISREG(info.st_mode or 0) or info.st_size != size:
            checks.append(result("备份产物", "严重", f"{name} 的类型或大小与清单不符"))
    if len(checks) == 1:
        checks.append(result("备份产物", "已采集", f"{len(files)} 个文件已核对"))
        if manifest.get("type") == "full" and manifest.get("consistent_at"):
            point = checked_time(manifest["consistent_at"])
            if point > completed:
                raise ValueError("一致性时刻晚于完成时间")
            age = (datetime.now(timezone.utc) - point).total_seconds() / 3600
            checks.append(result("周期备份覆盖", "严重" if age > config["max_age"] else "已采集",
                                 f"按全备清单推算 {point.isoformat()}，距今 {age:.1f} 小时"))
        else:
            checks.append(result("恢复覆盖", "未知", "缺少全备一致性时刻或需验证增量依赖"))
    checks.append(result("完整性", "未验证", "已核对清单与文件元数据"))
    return checks


def run_probe(instance, password, health, backup, connection_only=False):
    payload = json.dumps([instance, password, health, backup, connection_only], ensure_ascii=True)
    try:
        completed = subprocess.run([sys.executable, str(Path(__file__).resolve())],
                                   input=payload, capture_output=True, encoding="utf-8", timeout=18, check=True)
        return json.loads(completed.stdout)
    except subprocess.TimeoutExpired:
        return [result("数据库采集", "未知", "超出采集时限")]
    except (subprocess.SubprocessError, OSError, ValueError):
        return [result("数据库采集", "未知", "采集进程异常")]


if __name__ == "__main__":
    print(json.dumps(collect_database(*json.load(sys.stdin)), ensure_ascii=True, default=str))

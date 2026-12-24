import io
import json
import ssl
import stat
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import openpyxl
from pypdf import PdfReader

import app
import models
import report_excel
import report_pdf
from database_inspection import collect_database, database_connection_error, inspect_storage, mysql_tls_context
from test_regressions import seed_login_session


class DatabaseInspectionTests(unittest.TestCase):
    def test_pdf_starts_long_resource_table_on_the_first_page(self):
        rows = [{"ip": f"192.0.2.{index}", "ok": False, "error": "连接超时"} for index in range(1, 37)]
        with TemporaryDirectory() as root, patch.object(report_pdf, "REPORT_DIR", root):
            filename = report_pdf.generate_pdf_report("测试项目", "巡检人", "2026-12-24", rows)
            with open(filename, "rb") as stream:
                pages = PdfReader(stream).pages
                first_page = pages[0].extract_text()
                self.assertIn("192.0.2.1", first_page)
                self.assertIn("未采集", first_page)
                self.assertIn("签字确认", pages[-1].extract_text())

    def test_reports_put_database_conclusions_above_the_final_issue_section(self):
        def instance(name, state, detail):
            return {"name": name, "engine": "mysql", "collected_at": "2026-12-24T08:00:00+08:00",
                    "checks": [{"item": "连接检查", "state": state, "detail": detail}]}

        findings = [
            instance("测试正常库", "正常", "查询通过"),
            instance("测试故障库", "严重", "复制停止"),
            instance("测试待核实库", "未知", "缺少采集权限"),
        ]
        with (
            TemporaryDirectory() as root,
            patch.object(report_excel, "REPORT_DIR", root),
            patch.object(report_pdf, "REPORT_DIR", root),
        ):
            data = dict(project_name="测试报告", inspector="巡检人", date_str="2026-12-24",
                        rows=[], database_results=findings)
            with open(report_excel.generate_excel_report(**data), "rb") as stream:
                book = openpyxl.load_workbook(stream)
            summary = list(book.active.values)
            detail = next(i for i, row in enumerate(summary) if "数据库巡检记录" in str(row[0]))
            overview = next(i for i, row in enumerate(summary) if "数据库巡检汇总" in str(row[0]))
            issues = next(i for i, row in enumerate(summary) if "异常问题详情" in str(row[0]))
            self.assertLess(detail, overview)
            self.assertLess(overview, issues)
            self.assertEqual([row[3] for row in summary[overview + 2:overview + 5]],
                             ["正常", "有问题", "待确认"])
            self.assertEqual([row[1] for row in summary[issues + 2:issues + 4]],
                             ["测试故障库", "测试待核实库"])
            self.assertNotIn("服务器巡检明细", str(summary))
            with open(report_pdf.generate_pdf_report(**data), "rb") as stream:
                text = "".join(page.extract_text() for page in PdfReader(stream).pages)
            self.assertLess(text.index("数据库巡检记录"), text.index("数据库巡检汇总"))
            self.assertLess(text.index("数据库巡检汇总"), text.index("异常问题详情"))
            self.assertIn("有问题", text)
            self.assertIn("待确认", text)
            self.assertIn("缺少采集权限", text.split("异常问题详情")[-1])

    def test_mysql_tls_keeps_identity_verification_and_requires_a_ca_for_ca_only_mode(self):
        context = mysql_tls_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        with self.assertRaisesRegex(ValueError, "专用 CA"):
            mysql_tls_context(ca_only=True)
        with self.assertRaisesRegex(ValueError, "PEM"):
            mysql_tls_context("-----BEGIN PRIVATE KEY-----")

    def test_mysql_diagnostic_reports_certificate_errors_wrapped_by_driver(self):
        wrapped = RuntimeError(2003, "driver detail")
        cause = ssl.SSLCertVerificationError("self-signed certificate")
        cause.verify_code = 19
        wrapped.original_exception = cause
        message = database_connection_error(wrapped, "mysql")
        self.assertIn("CA 证书", message)
        self.assertNotIn("driver detail", message)
        cause.verify_code = 64
        self.assertIn("连接地址不匹配", database_connection_error(wrapped, "mysql"))

    def test_health_queries_for_mysql_and_dm(self):
        responses = {
            "mysql": [
                [{}], [{"version": "8.4.0", "read_only": 0, "instance_id": "mysql-test"}], [{"value": 300}],
                [{"variable_name": "Threads_connected", "value": 8},
                 {"variable_name": "Threads_running", "value": 2}],
                [{"n": 10}], [{"oldest": 40, "waiting": 35}], [{"enabled": 1}],
            ],
            "dm": [
                [{}], [{"instance_name": "dm-test", "svr_version": "DM8", "status$": "OPEN", "mode$": "NORMAL",
                        "start_time": "2026-01-01 00:00:00", "uptime_seconds": 90062}],
                [{"total": 9, "active_count": 2}], [{"n": 10}], [{"n": 0}],
                [{"name": "MAIN", "status$": 0}],
                [{"tablespace_name": "MAIN", "allocated": 100, "free_bytes": 5}],
            ],
        }
        dm_driver = SimpleNamespace(connect=Mock(return_value=Mock()))
        for engine, queries in responses.items():
            with (
                self.subTest(engine=engine),
                patch("database_inspection.connect_mysql", return_value=Mock()),
                patch.dict("sys.modules", {"dmPython": dm_driver}),
                patch("database_inspection.query", side_effect=queries),
            ):
                instance = dict(engine=engine, host="localhost", port=3306, username="inspection",
                                config=dict(warning=80, critical=90, replica=False))
                findings = collect_database(instance, "example", health=True, backup=False)
                self.assertEqual(findings[0]["state"], "正常")
                self.assertEqual(findings[1]["state"], "正常")
                self.assertIn("正常运行 · 启动时间", findings[1]["detail"])
                self.assertEqual(findings[2]["state"], "预警" if engine == "mysql" else "严重")
                self.assertNotIn("未知", [item["state"] for item in findings])
                if engine == "mysql":
                    self.assertEqual(findings[-1]["detail"], "开启")
                    self.assertIn("已运行 0天0小时5分0秒", findings[1]["detail"])
                else:
                    self.assertIn("2026年01月01日 00时00分00秒 · 已运行 1天1小时1分2秒", findings[1]["detail"])

    def test_manifest_reports_coverage_and_detects_missing_file(self):
        now = datetime.now(timezone.utc).isoformat()
        manifest = dict(instance="demo", status="success", type="full",
                        consistent_at=now, completed_at=now, files=[dict(name="data.bak", size=25)])
        storage = Mock()
        storage.open.side_effect = lambda *args: io.BytesIO(json.dumps(manifest).encode())
        storage.normalize.side_effect = lambda path: path
        storage.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG, st_size=25)
        instance = {"config": dict(backup_dir="/backup", manifest="latest.json", backup_identity="demo", max_age=26)}
        self.assertEqual([item["state"] for item in inspect_storage(storage, instance)],
                         ["已采集", "已采集", "已采集", "未验证"])
        storage.lstat.side_effect = FileNotFoundError
        self.assertEqual(inspect_storage(storage, instance)[1]["state"], "严重")

    def test_backup_only_works_through_manual_saved_and_scheduled_tasks_and_both_reports(self):
        with (
            TemporaryDirectory() as root,
            patch.object(models, "SQLITE_PATH", str(Path(root) / "ops.db")),
            patch.object(report_excel, "REPORT_DIR", root),
            patch.object(report_pdf, "REPORT_DIR", root),
            patch.object(app, "load_aes_key", return_value=b"X" * 32),
            patch.object(app, "get_servers_by_group_param", side_effect=AssertionError("unexpected host scan")),
            patch.object(app, "_ai_maybe_auto_insight"),
        ):
            models.init_db()
            models.add_user("db-admin", "test-sample-admin", role="admin")
            client = app.app.test_client()
            seed_login_session(client, "db-admin")
            headers = {"X-CSRFToken": "test-csrf-token"}
            response = client.post("/api/database_instances", headers=headers, json=dict(
                name="=Test", engine="mysql", host="db.example", username="readonly", password="test-secret",
                enabled=True))
            self.assertEqual(response.status_code, 200)
            instance_id = response.json["id"]
            for route in ("/inspect", "/server_inspect"):
                page = client.get(route)
                self.assertEqual(page.status_code, 200)
                self.assertIn(b'id="dbAssetDialog"', page.data)
            self.assertEqual(client.get("/database_instances").location, "/inspect")
            self.assertEqual(client.get("/api/database_instances").json["instances"][0]["id"], instance_id)
            payload = dict(task_name="db backup", project_name="demo", inspector="tester", report_format="excel",
                           check_cpu=False, check_mem=False, check_disk=False,
                           database_checks=dict(health=False, backup=True, ids=[instance_id]))
            self.assertEqual(client.post("/api/save_task", headers=headers, json=payload).status_code, 200)
            task = models.list_inspection_tasks()[0]
            self.assertEqual(task["database_checks"], payload["database_checks"])
            schedule = datetime.now()
            models.toggle_task_schedule(task["id"], schedule.strftime("%H:%M"))
            self.assertEqual(app.dispatch_scheduled_tasks(schedule), 1)
            scheduled = models.claim_next_inspection_run()
            self.assertEqual(client.post("/api/run_task", headers=headers,
                                         json={"task_id": task["id"]}).status_code, 200)
            saved = models.claim_next_inspection_run()
            self.assertEqual(client.post("/api/start_inspection", headers=headers,
                                         json={**payload, "task_name": "db backup PDF", "report_format": "pdf"}).status_code, 200)
            manual = models.claim_next_inspection_run()
            self.assertEqual([scheduled["source"], saved["source"], manual["source"]], ["scheduled", "saved", "manual"])
            for job in (scheduled, saved, manual):
                self.assertNotIn("test-secret", job["payload"])
                result = app.run_inspection(job["run_id"], **json.loads(job["payload"]))
                self.assertTrue(result["success"], result)
                self.assertEqual(client.get("/database_inspection/" + job["run_id"]).status_code, 200)
                output = result["report_path"]
                if output.endswith(".xlsx"):
                    with open(output, "rb") as stream:
                        workbook = openpyxl.load_workbook(stream)
                    sheet = workbook["数据库巡检"]
                    self.assertEqual((sheet["A2"].value, sheet["A2"].data_type), ("=Test", "s"))
                    self.assertEqual(sheet["E2"].value, "待确认")
                else:
                    with open(output, "rb") as stream:
                        pages = PdfReader(stream).pages
                        self.assertIn("数据库巡检", "".join(page.extract_text() for page in pages))

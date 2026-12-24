# -*- coding: utf-8 -*-
import logging
import os
from typing import Any, Dict, List, Tuple

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.worksheet.page import PageMargins

from config import CPU_THRESHOLD, DISK_THRESHOLD, MEM_THRESHOLD, REPORT_DIR
from report_utils import (
    build_abnormal_lines,
    build_disk_change_lines,
    build_report_filename,
    build_row_issue_labels,
    database_report_issues,
    summarize_database_results,
)


LOG = logging.getLogger(__name__)


FONT_NAME = "Microsoft YaHei"
TEXT = "24282D"
MUTED = "585E65"
BORDER_COLOR = "DDE0E3"
HEADER_GRAY = "F1F2F3"
AMBER = "855613"
RED = "9D3035"


def _fill(color: str) -> PatternFill:
    return PatternFill(fill_type="solid", fgColor=color)


def _font(size: float = 10, color: str = TEXT, bold: bool = False) -> Font:
    return Font(name=FONT_NAME, size=size, color=color, bold=bold)


def _thin_border(color: str = BORDER_COLOR) -> Border:
    side = Side(style="thin", color=color)
    return Border(bottom=side)


def _style_range(ws, row: int, start_col: int = 1, end_col: int = 8,
                 fill: str = None, border: Border = None) -> None:
    for col in range(start_col, end_col + 1):
        cell = ws.cell(row, col)
        if fill:
            cell.fill = _fill(fill)
        cell.border = border or _thin_border()


def _section_band(ws, row: int, title: str, note: str = "") -> None:
    _style_range(ws, row, border=Border(bottom=Side(style="thin", color=MUTED)))
    ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=8)
    cell = ws.cell(row, 1)
    cell.value = f"{title}    {note}" if note else title
    cell.font = _font(11, TEXT, True)
    cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[row].height = 22


def _table_header(ws, row: int, labels: List[Tuple[str, int, int]]) -> None:
    _style_range(ws, row, fill=HEADER_GRAY)
    for label, start_col, end_col in labels:
        if end_col > start_col:
            ws.merge_cells(
                start_row=row, start_column=start_col,
                end_row=row, end_column=end_col,
            )
        cell = ws.cell(row, start_col)
        cell.value = label
        cell.font = _font(9.5, TEXT, True)
        cell.alignment = Alignment(horizontal="center", vertical="center")
    ws.row_dimensions[row].height = 21


def _status_color(status: str) -> str:
    if status in {"连接失败", "有问题", "严重", "异常"}:
        return RED
    if status in {"告警", "预警", "待确认", "未验证"}:
        return AMBER
    if status in {"信息", "不适用"}:
        return MUTED
    return TEXT


def _split_issue_line(line: str) -> Tuple[str, str]:
    target, separator, detail = str(line).partition(":")
    if not separator:
        target, separator, detail = str(line).partition("：")
    return (target.strip(), detail.strip()) if separator else ("—", str(line).strip())


def _safe_metric(row: Dict[str, Any], key: str) -> Any:
    if not row.get("ok"):
        return None
    try:
        return float(row.get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0.0


def generate_excel_report(
    project_name: str,
    inspector: str,
    date_str: str,
    rows: List[Dict[str, Any]],
    proxy_results: List[Dict[str, Any]] = None,
    check_cpu: bool = True,
    check_mem: bool = True,
    check_disk: bool = True,
    task_name: str = None,
    cpu_threshold: float = CPU_THRESHOLD,
    mem_threshold: float = MEM_THRESHOLD,
    disk_threshold: float = DISK_THRESHOLD,
    database_results=None,
    report_run_id=None,
) -> str:
    proxy_results = proxy_results or []
    database_summaries = summarize_database_results(database_results)
    show_resources = bool(rows) or not database_summaries

    status_rows = []
    success_count = warning_count = fail_count = 0
    for row in rows:
        if not row.get("ok", False):
            status = "连接失败"
            fail_count += 1
        else:
            issues = build_row_issue_labels(
                row, check_cpu, check_mem, check_disk,
                cpu_threshold, mem_threshold, disk_threshold,
            )
            if issues:
                status = f"告警（{'、'.join(issues)}）"
                warning_count += 1
            else:
                status = "正常"
                success_count += 1
        status_rows.append((row, status))

    threshold_labels = []
    if check_cpu:
        threshold_labels.append(f"CPU ≥ {cpu_threshold:g}%")
    if check_mem:
        threshold_labels.append(f"内存 ≥ {mem_threshold:g}%")
    if check_disk:
        threshold_labels.append(f"磁盘 ≥ {disk_threshold:g}%")
    threshold_text = "  ·  ".join(threshold_labels) or "未启用资源巡检"

    wb = Workbook()
    title = "数据库巡检报告" if database_results and not rows and not proxy_results else "巡检报告" if database_results else "服务器巡检报告"
    wb.properties.title = title
    wb.properties.creator = inspector or ""
    wb.properties.subject = title
    ws = wb.active
    ws.title = "巡检总览" if database_summaries else "服务器巡检报告"
    ws.sheet_view.showGridLines = False
    ws.sheet_view.zoomScale = 90
    ws.sheet_properties.pageSetUpPr.fitToPage = True

    column_widths = {
        "A": 7, "B": 18, "C": 20, "D": 14,
        "E": 14, "F": 14, "G": 17, "H": 31,
    }
    for col, width in column_widths.items():
        ws.column_dimensions[col].width = width

    # 标题区
    ws.merge_cells("A1:H1")
    ws["A1"] = title
    ws["A1"].font = _font(20, TEXT, True)
    ws["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 34
    ws.row_dimensions[2].height = 8

    # 基本信息
    def info_field(info_row, start_col, end_col, label, value):
        _style_range(ws, info_row, start_col, end_col)
        value_col = start_col + (2 if start_col == 1 else 1)
        if value_col - start_col > 1:
            ws.merge_cells(start_row=info_row, start_column=start_col, end_row=info_row, end_column=value_col - 1)
        ws.merge_cells(start_row=info_row, start_column=value_col, end_row=info_row, end_column=end_col)
        label_cell = ws.cell(info_row, start_col, label)
        label_cell.font = _font(9.5, MUTED)
        label_cell.alignment = Alignment(vertical="center", indent=1)
        value_cell = ws.cell(info_row, value_col, str(value or "未填写"))
        value_cell.data_type = "s"
        value_cell.font = _font(10, TEXT)
        value_cell.alignment = Alignment(vertical="center", wrap_text=True, indent=1)
        lines = len(str(value or "")) // (65 if end_col - start_col > 3 else 26) + 1
        ws.row_dimensions[info_row].height = max(ws.row_dimensions[info_row].height or 0, 31, 15 * lines + 12)

    info_field(4, 1, 8, "项目名称", project_name)
    info_field(5, 1, 4, "巡检时间", date_str)
    info_field(5, 5, 8, "巡检人", inspector)
    if show_resources:
        info_field(6, 1, 8, "告警阈值", threshold_text)
    elif database_summaries:
        info_field(6, 1, 8, "数据库实例", f"{len(database_summaries)} 个")
    current_row = 7
    section_index = 0
    if show_resources:
        # 资源统计与明细
        _style_range(ws, 8)
        ws.merge_cells("A8:H8")
        overview = ws["A8"]
        overview.value = f"巡检 {len(rows)} 台　正常 {success_count} 台　告警 {warning_count} 台　连接失败 {fail_count} 台"
        overview.font = _font(9.5, MUTED)
        overview.alignment = Alignment(vertical="center", indent=1)
        ws.row_dimensions[8].height = 23

        current_row = 10
        _section_band(ws, current_row, "01  服务器巡检明细", f"共 {len(rows)} 台")
        current_row += 1

        headers = [("序号", 1, 1), ("服务器 IP", 2, 2), ("系统运行时间", 3, 3)]
        metric_columns = []
        next_col = 4
        if check_cpu:
            headers.append(("CPU 使用率", next_col, next_col))
            metric_columns.append((next_col, "cpu", cpu_threshold))
            next_col += 1
        if check_mem:
            headers.append(("内存使用率", next_col, next_col))
            metric_columns.append((next_col, "mem", mem_threshold))
            next_col += 1
        if check_disk:
            headers.append(("磁盘使用率", next_col, next_col))
            metric_columns.append((next_col, "disk", disk_threshold))
            next_col += 1
        status_col = next_col
        headers.append(("巡检状态", status_col, 8))
        _table_header(ws, current_row, headers)

        if not status_rows:
            current_row += 1
            _style_range(ws, current_row)
            ws.merge_cells(start_row=current_row, start_column=1, end_row=current_row, end_column=8)
            ws.cell(current_row, 1).value = "当前没有可展示的巡检数据"
            ws.cell(current_row, 1).font = _font(10, MUTED)
            ws.cell(current_row, 1).alignment = Alignment(horizontal="center", vertical="center")
            ws.row_dimensions[current_row].height = 29
        else:
            for index, (row_data, status) in enumerate(status_rows, start=1):
                current_row += 1
                _style_range(ws, current_row)
                values = [index, row_data.get("ip", ""), row_data.get("uptime", "未知")]
                for _, key, _ in metric_columns:
                    values.append(_safe_metric(row_data, key))
                for col, value in enumerate(values, start=1):
                    cell = ws.cell(current_row, col)
                    cell.value = "—" if value is None else value
                    cell.font = _font(9.5, TEXT, col == 2)
                    cell.alignment = Alignment(
                        horizontal="left" if col in (2, 3) else "center",
                        vertical="center", wrap_text=col == 3,
                    )

                for col, key, threshold in metric_columns:
                    cell = ws.cell(current_row, col)
                    if cell.value != "—":
                        cell.number_format = '0.0"%"'
                        if float(cell.value) >= float(threshold):
                            cell.font = _font(9.5, AMBER, True)

                status_base = "正常" if status == "正常" else ("连接失败" if status == "连接失败" else "告警")
                color = _status_color(status_base)
                if status_col < 8:
                    ws.merge_cells(
                        start_row=current_row, start_column=status_col,
                        end_row=current_row, end_column=8,
                    )
                status_cell = ws.cell(current_row, status_col)
                status_cell.value = status
                status_cell.font = _font(9.5, color, True)
                status_cell.alignment = Alignment(horizontal="center", vertical="center", shrink_to_fit=True)
                ws.row_dimensions[current_row].height = 25

        section_index += 1

    # 网关代理检测
    if proxy_results:
        current_row += 2
        proxy_success_count = sum(1 for result in proxy_results if result.get("success"))
        proxy_fail_count = len(proxy_results) - proxy_success_count
        section_index += 1
        _section_band(
            ws, current_row, f"{section_index:02d}  网关代理检测",
            f"正常 {proxy_success_count} 台  ·  异常 {proxy_fail_count} 台",
        )
        current_row += 1
        _table_header(ws, current_row, [
            ("序号", 1, 1), ("服务器 IP", 2, 3),
            ("代理状态", 4, 5), ("检测结果", 6, 8),
        ])
        for index, result in enumerate(proxy_results, start=1):
            current_row += 1
            _style_range(ws, current_row)
            ws.merge_cells(start_row=current_row, start_column=2, end_row=current_row, end_column=3)
            ws.merge_cells(start_row=current_row, start_column=4, end_row=current_row, end_column=5)
            ws.merge_cells(start_row=current_row, start_column=6, end_row=current_row, end_column=8)

            if result.get("success"):
                proxy_status = "正常"
            elif result.get("error"):
                proxy_status = "连接失败"
            else:
                proxy_status = "异常"
            output = result.get("output", "")
            detail = output or result.get("error", "") or "未包含成功关键词"

            ws.cell(current_row, 1).value = index
            ws.cell(current_row, 2).value = result.get("ip", "")
            ws.cell(current_row, 4).value = proxy_status
            ws.cell(current_row, 6).value = detail
            for col in (1, 2, 4, 6):
                cell = ws.cell(current_row, col)
                cell.font = _font(9.2, TEXT, col == 2)
                cell.alignment = Alignment(
                    horizontal="left" if col in (2, 6) else "center",
                    vertical="center", wrap_text=col == 6,
                )
            color = _status_color(proxy_status)
            ws.cell(current_row, 4).font = _font(9.2, color, True)
            ws.row_dimensions[current_row].height = 27

    # 磁盘变更记录
    disk_change_lines = build_disk_change_lines(rows, check_disk=check_disk)
    if disk_change_lines:
        current_row += 2
        section_index += 1
        _section_band(ws, current_row, f"{section_index:02d}  磁盘变更记录", f"共 {len(disk_change_lines)} 项")
        current_row += 1
        _table_header(ws, current_row, [
            ("序号", 1, 1), ("影响对象", 2, 3), ("变更内容", 4, 8),
        ])
        for index, line in enumerate(disk_change_lines, start=1):
            current_row += 1
            target, detail = _split_issue_line(line)
            _style_range(ws, current_row)
            ws.merge_cells(start_row=current_row, start_column=2, end_row=current_row, end_column=3)
            ws.merge_cells(start_row=current_row, start_column=4, end_row=current_row, end_column=8)
            ws.cell(current_row, 1).value = index
            ws.cell(current_row, 2).value = target
            ws.cell(current_row, 4).value = detail
            ws.cell(current_row, 1).font = _font(9.2, TEXT, True)
            ws.cell(current_row, 2).font = _font(9.2, TEXT, True)
            ws.cell(current_row, 4).font = _font(9.2, TEXT)
            ws.cell(current_row, 1).alignment = Alignment(horizontal="center", vertical="center")
            ws.cell(current_row, 2).alignment = Alignment(horizontal="left", vertical="center")
            ws.cell(current_row, 4).alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
            ws.row_dimensions[current_row].height = 29

    if database_summaries:
        current_row += 2
        section_index += 1
        _section_band(ws, current_row, f"{section_index:02d}  数据库巡检记录")
        for item in database_summaries:
            if len(database_summaries) > 1:
                current_row += 1
                _section_band(ws, current_row, f"实例 · {item['name']}（{item['engine_label']}）")
            current_row += 1
            _table_header(ws, current_row, [("检查项", 1, 3), ("结果", 4, 4), ("说明与证据", 5, 8)])
            for check in item["checks"]:
                current_row += 1
                _style_range(ws, current_row)
                ws.merge_cells(start_row=current_row, start_column=1, end_row=current_row, end_column=3)
                ws.merge_cells(start_row=current_row, start_column=5, end_row=current_row, end_column=8)
                for column, value in ((1, check["item"]), (4, check["state"]), (5, check["detail"])):
                    cell = ws.cell(current_row, column, value)
                    cell.data_type = "s"
                    cell.font = _font(9.5)
                    cell.alignment = Alignment(vertical="center", wrap_text=True)
                color = _status_color(check["state"])
                ws.cell(current_row, 4).font = _font(9.5, color, True)
                ws.row_dimensions[current_row].height = min(390, max(23, 14 * (len(check["detail"]) // 38 + 1)))

        current_row += 2
        section_index += 1
        _section_band(ws, current_row, f"{section_index:02d}  数据库巡检汇总")
        current_row += 1
        _table_header(ws, current_row, [
            ("数据库实例", 1, 2), ("类型", 3, 3), ("结论", 4, 4),
            ("正常", 5, 5), ("问题", 6, 6), ("待确认", 7, 7), ("信息", 8, 8),
        ])
        for item in database_summaries:
            current_row += 1
            _style_range(ws, current_row)
            ws.merge_cells(start_row=current_row, start_column=1, end_row=current_row, end_column=2)
            values = [(1, item["name"]), (3, item["engine_label"]), (4, item["status"])]
            values.extend(enumerate(item["totals"], start=5))
            for column, value in values:
                cell = ws.cell(current_row, column, value)
                if isinstance(value, str):
                    cell.data_type = "s"
                cell.font = _font(9.5, bold=column in {1, 4})
                cell.alignment = Alignment(horizontal="left" if column == 1 else "center",
                                           vertical="center", wrap_text=True)
            color = _status_color(item["status"])
            ws.cell(current_row, 4).font = _font(9.5, color, True)
            ws.row_dimensions[current_row].height = 24

    abnormal_lines = build_abnormal_lines(
        rows, check_cpu=check_cpu, check_mem=check_mem, check_disk=check_disk,
        proxy_results=proxy_results, cpu_threshold=cpu_threshold,
        mem_threshold=mem_threshold, disk_threshold=disk_threshold,
    )

    issues = [(*_split_issue_line(line), "异常") for line in abnormal_lines]
    issues.extend((target, detail, state) for target, state, detail in database_report_issues(database_summaries))

    # 异常问题详情
    current_row += 2
    section_index += 1
    _section_band(ws, current_row, f"{section_index:02d}  异常问题详情", f"共 {len(issues)} 项")
    current_row += 1
    _table_header(ws, current_row, [
        ("序号", 1, 1), ("影响对象", 2, 3), ("结果", 4, 4), ("问题描述", 5, 8),
    ])
    if issues:
        for index, (target, detail, state) in enumerate(issues, start=1):
            current_row += 1
            color = _status_color(state)
            _style_range(ws, current_row)
            ws.merge_cells(start_row=current_row, start_column=2, end_row=current_row, end_column=3)
            ws.merge_cells(start_row=current_row, start_column=5, end_row=current_row, end_column=8)
            ws.cell(current_row, 1).value = index
            ws.cell(current_row, 2).value = target
            ws.cell(current_row, 2).data_type = "s"
            ws.cell(current_row, 4).value = state
            ws.cell(current_row, 5).value = detail
            ws.cell(current_row, 5).data_type = "s"
            ws.cell(current_row, 1).font = _font(9.2, color, True)
            ws.cell(current_row, 2).font = _font(9.2, TEXT, True)
            ws.cell(current_row, 4).font = _font(9.2, color, True)
            ws.cell(current_row, 5).font = _font(9.2, TEXT)
            ws.cell(current_row, 1).alignment = Alignment(horizontal="center", vertical="center")
            ws.cell(current_row, 2).alignment = Alignment(horizontal="left", vertical="center")
            ws.cell(current_row, 4).alignment = Alignment(horizontal="center", vertical="center")
            ws.cell(current_row, 5).alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
            ws.row_dimensions[current_row].height = min(390, max(24, 14 * (len(detail) // 38 + 1)))
    else:
        current_row += 1
        _style_range(ws, current_row)
        ws.merge_cells(start_row=current_row, start_column=1, end_row=current_row, end_column=8)
        ws.cell(current_row, 1).value = "本次巡检未发现异常问题"
        ws.cell(current_row, 1).font = _font(10, TEXT, True)
        ws.cell(current_row, 1).alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[current_row].height = 29

    # 签字区
    current_row += 2
    _section_band(ws, current_row, "签字确认")
    current_row += 1
    for col in range(1, 9):
        ws.cell(current_row, col).font = _font(9.5, MUTED)
        ws.cell(current_row, col).alignment = Alignment(vertical="bottom")
    ws.merge_cells(start_row=current_row, start_column=1, end_row=current_row, end_column=2)
    ws.merge_cells(start_row=current_row, start_column=4, end_row=current_row, end_column=5)
    ws.merge_cells(start_row=current_row, start_column=7, end_row=current_row, end_column=8)
    ws.cell(current_row, 1).value = "巡检人：________________"
    ws.cell(current_row, 4).value = "审核人：________________"
    ws.cell(current_row, 7).value = "日期：__________________"
    ws.row_dimensions[current_row].height = 31

    # 打印与视图设置
    ws.print_title_rows = "1:1"
    ws.print_area = f"A1:H{current_row}"
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_margins = PageMargins(left=0.28, right=0.28, top=0.38, bottom=0.45, header=0.15, footer=0.2)
    ws.oddFooter.center.text = "第 &P 页 / 共 &N 页"
    ws.oddFooter.center.size = 8
    ws.oddFooter.center.color = MUTED
    ws.oddFooter.right.text = title
    ws.oddFooter.right.size = 8
    ws.oddFooter.right.color = MUTED

    os.makedirs(REPORT_DIR, exist_ok=True)
    filename = build_report_filename(task_name or project_name, "xlsx", run_id=report_run_id)
    output_path = os.path.join(REPORT_DIR, filename)
    try:
        if database_results:
            database_sheet = wb.create_sheet("数据库巡检")
            database_sheet.sheet_view.showGridLines = False
            database_sheet.append(["数据库实例", "类型", "采集时间", "检查项", "结果", "证据"])
            for cell in database_sheet[1]:
                cell.fill = _fill(HEADER_GRAY)
                cell.font = _font(color=TEXT, bold=True)
                cell.alignment = Alignment(vertical="center")
            database_sheet.row_dimensions[1].height = 25
            for item in database_summaries:
                for check in item["checks"]:
                    database_sheet.append([item["name"], item["engine_label"], item["collected_at"],
                                           check["item"], check["state"], check["detail"]])
                    for cell in database_sheet[database_sheet.max_row]:
                        cell.data_type = "s"
                        cell.font = _font(9.5)
                        cell.alignment = Alignment(vertical="center", wrap_text=True)
                        cell.border = _thin_border()
                    state_cell = database_sheet.cell(database_sheet.max_row, 5)
                    color = _status_color(check["state"])
                    state_cell.font = _font(9.5, color, True)
                    database_sheet.row_dimensions[database_sheet.max_row].height = max(
                        26, 15 * (len(check["detail"]) // 44 + 1),
                    )
            for column, width in zip("ABCDEF", (25, 12, 28, 23, 14, 78)):
                database_sheet.column_dimensions[column].width = width
            database_sheet.freeze_panes = "A2"
            database_sheet.auto_filter.ref = database_sheet.dimensions
            database_sheet.print_title_rows = "1:1"
            database_sheet.print_area = database_sheet.dimensions
            database_sheet.page_setup.orientation = "landscape"
            database_sheet.page_setup.paperSize = database_sheet.PAPERSIZE_A4
            database_sheet.page_setup.fitToWidth = 1
            database_sheet.page_setup.fitToHeight = 0
            database_sheet.sheet_properties.pageSetUpPr.fitToPage = True
            database_sheet.page_margins = ws.page_margins
            database_sheet.oddFooter.center.text = "第 &P 页 / 共 &N 页"
        wb.save(output_path)
    except Exception as exc:
        LOG.error("巡检 Excel 报告写入失败 error_type=%s", type(exc).__name__)
        raise
    LOG.info("巡检 Excel 报告已生成 rows=%s", len(rows))
    return output_path

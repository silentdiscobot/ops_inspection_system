# -*- coding: utf-8 -*-
import logging
import os
from html import escape
from typing import List, Dict, Any
from config import REPORT_DIR, CPU_THRESHOLD, MEM_THRESHOLD, DISK_THRESHOLD
from report_utils import (
    build_report_filename, build_abnormal_lines, build_disk_change_lines, build_row_issue_labels,
    database_report_issues, summarize_database_results,
)

LOG = logging.getLogger(__name__)


try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import CondPageBreak, SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

def find_chinese_font():
    """查找系统中可用的中文字体"""
    font_paths = [
        # Windows 常见字体路径
        'C:/Windows/Fonts/msyh.ttc',
        'C:/Windows/Fonts/Deng.ttf',
        'C:/Windows/Fonts/simsun.ttc',
        'C:/Windows/Fonts/simhei.ttf',
        'C:/Windows/Fonts/msyh.ttf',
        'C:/Windows/Fonts/msyhbd.ttf',
        'C:/Windows/Fonts/simkai.ttf',
        # macOS 常见字体路径
        '/Library/Fonts/Songti.ttc',
        '/Library/Fonts/Heiti.ttc',
        '/Library/Fonts/Hiragino Sans GB.ttc',
        # Linux wqy-zenhei 可能的路径
        '/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc',
        '/usr/share/fonts/truetype/wqy/wqy-microhei.ttc',
        '/usr/share/fonts/opentype/wqy/wqy-zenhei.ttc',
        '/usr/share/fonts/wqy-zenhei/wqy-zenhei.ttc',
        '/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc',
        '/usr/share/fonts/truetype/noto/NotoSerifCJK-Regular.ttc',
        # 扫描常见字体目录
        '/usr/share/fonts/truetype/freefont/FreeSans.ttf',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
        '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
        # Docker 环境中 fonts-wqy-zenhei 的安装路径
        '/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc',
        '/usr/share/fonts/truetype/wqy/wqy-zenhei/wqy-zenhei.ttc',
    ]

    for path in font_paths:
        if os.path.exists(path):
            return path
    
    # 尝试使用 fc-list 命令查找字体
    try:
        import subprocess
        result = subprocess.run(['fc-list', '--format=%{file}\n'], 
                                capture_output=True, text=True)
        for line in result.stdout.split('\n'):
            line = line.strip()
            if line:
                # 优先查找中文字体
                if ('wqy' in line.lower() or 'zenhei' in line.lower() or 
                    'songti' in line.lower() or 'heiti' in line.lower() or
                    'noto' in line.lower() or 'cjk' in line.lower()):
                    if os.path.exists(line):
                        return line
                # 查找通用字体作为备选
                elif ('dejavu' in line.lower() or 'freefont' in line.lower()):
                    if os.path.exists(line):
                        return line
    except Exception:
        pass
    
    return None

def generate_pdf_report(project_name: str, inspector: str, date_str: str, rows: List[Dict[str, Any]], proxy_results: List[Dict[str, Any]] = None, check_cpu: bool = True, check_mem: bool = True, check_disk: bool = True, task_name: str = None, cpu_threshold: float = CPU_THRESHOLD, mem_threshold: float = MEM_THRESHOLD, disk_threshold: float = DISK_THRESHOLD, database_results=None, report_run_id=None) -> str:
    """生成PDF格式的巡检报告"""
    if not PDF_AVAILABLE:
        LOG.error("巡检 PDF 报告生成失败，缺少 ReportLab")
        raise ImportError("需要安装 reportlab 库来生成 PDF 报告")
    
    # 注册中文字体
    font_path = find_chinese_font()
    if font_path:
        # 使用 TrueType 字体
        font_name = 'ChineseFont'
        font_bold_name = 'ChineseFont-Bold'
        try:
            # .ttc 是字体集合，需要指定 subfontIndex
            if font_path.lower().endswith('.ttc'):
                pdfmetrics.registerFont(TTFont(font_name, font_path, subfontIndex=0))
            else:
                pdfmetrics.registerFont(TTFont(font_name, font_path))
            # 尝试注册粗体版本
            if 'msyh' in font_path.lower():
                # 微软雅黑有单独的粗体文件
                stem, extension = os.path.splitext(font_path)
                bold_path = f'{stem}bd{extension}'
                if os.path.exists(bold_path):
                    pdfmetrics.registerFont(TTFont(font_bold_name, bold_path, subfontIndex=0))
                else:
                    font_bold_name = font_name
            else:
                font_bold_name = font_name
        except Exception as exc:
            LOG.warning("PDF 中文字体加载失败，使用默认字体 error_type=%s", type(exc).__name__)
            # 如果TTFont加载失败，尝试用不同的方式
            font_name = 'Helvetica'
            font_bold_name = 'Helvetica-Bold'
    else:
        font_name = 'Helvetica'
        font_bold_name = 'Helvetica-Bold'
    
    os.makedirs(REPORT_DIR, exist_ok=True)
    fname = build_report_filename(task_name or project_name, "pdf", run_id=report_run_id)
    out_path = os.path.join(REPORT_DIR, fname)
    
    doc = SimpleDocTemplate(out_path, pagesize=A4, leftMargin=17*mm, rightMargin=17*mm,
                            topMargin=14*mm, bottomMargin=15*mm)
    elements = []
    database_summaries = summarize_database_results(database_results)
    show_resources = bool(rows) or not database_summaries
    styles = getSampleStyleSheet()
    ink = colors.HexColor("#18344D")
    slate = colors.HexColor("#496079")
    edge = colors.HexColor("#DEE6EE")
    band = colors.HexColor("#F3F7FB")
    alert_red = colors.HexColor("#9D3035")
    alert_amber = colors.HexColor("#815300")
    status_green = colors.HexColor("#23624C")

    title_style = ParagraphStyle("ReportTitle", parent=styles["Heading1"], fontSize=21,
                                 leading=27, textColor=ink, fontName=font_bold_name, spaceAfter=7)
    heading_style = ParagraphStyle("ReportHeading", parent=styles["Heading2"], fontSize=12,
                                   leading=17, textColor=ink, fontName=font_bold_name,
                                   spaceBefore=5, spaceAfter=4, keepWithNext=False)
    normal_style = ParagraphStyle("ReportBody", parent=styles["BodyText"], fontSize=9.5,
                                  leading=13, textColor=ink, fontName=font_name, wordWrap="CJK")

    def section(title, min_space=42):
        # Reserve the heading and the first few rows without keeping an entire table together.
        elements.append(CondPageBreak(min_space))
        elements.append(Paragraph(title, heading_style))

    red_style = ParagraphStyle(
        'Red',
        parent=normal_style,
        textColor=alert_red,
    )
    
    green_style = ParagraphStyle(
        'Green',
        parent=normal_style,
        textColor=status_green,
    )
    
    # ========== 标题 ==========
    title = "数据库巡检报告" if database_results and not rows and not proxy_results else "巡检报告" if database_results else "服务器巡检报告"
    elements.append(Paragraph(title, title_style))
    section("基本信息")

    threshold_labels = []
    if check_cpu:
        threshold_labels.append(f"CPU ≥ {cpu_threshold:g}%")
    if check_mem:
        threshold_labels.append(f"内存 ≥ {mem_threshold:g}%")
    if check_disk:
        threshold_labels.append(f"磁盘 ≥ {disk_threshold:g}%")
    info_page_width = doc.width - 12  # ReportLab's frame has 6 pt padding on either side.
    label_style = ParagraphStyle("InfoLabel", parent=normal_style, textColor=slate)

    def info_pair(label, value):
        return [Paragraph(escape(label), label_style),
                Paragraph(escape(str(value or "未填写")), normal_style)]

    info_rows = [
        info_pair("项目名称", project_name) + ["", "", ""],
        info_pair("巡检时间", date_str) + [""] + info_pair("巡检人", inspector),
    ]
    spans = [("SPAN", (1, 0), (4, 0))]
    if show_resources:
        counts = info_pair("服务器数量", f"{len(rows)} 台")
        counts += [""] + info_pair("数据库实例", f"{len(database_summaries)} 个") if database_summaries else ["", "", ""]
        info_rows.append(counts)
        info_rows.append(info_pair("告警阈值", "　".join(threshold_labels) or "未启用资源巡检") + ["", "", ""])
        spans.append(("SPAN", (1, len(info_rows) - 1), (4, len(info_rows) - 1)))
    elif database_summaries:
        info_rows.append(info_pair("数据库实例", f"{len(database_summaries)} 个") + ["", "", ""])

    info_table = Table(info_rows, colWidths=[info_page_width * part for part in (.14, .33, .06, .14, .33)])
    info_table.setStyle(TableStyle([
        *spans,
        ("BACKGROUND", (0, 0), (-1, -1), band),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LINEBELOW", (0, 0), (-1, -1), .4, edge),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    elements.append(info_table)
    elements.append(Spacer(1, 7))

    if show_resources:
        # ========== 服务器巡检记录 ==========
        resource_heading = "服务器资源巡检记录" if database_summaries else "服务器巡检记录"
        section(resource_heading, min_space=61)
    
        # 动态生成表头
        headers = ["序号", "服务器IP", "系统运行时间"]
        if check_cpu:
            headers.append("CPU使用率")
        if check_mem:
            headers.append("内存使用率")
        if check_disk:
            headers.append("磁盘使用率")
        headers.append("状态")
        table_data = [headers]
    
        success_count = 0
        fail_count = 0
        warning_count = 0
    
        for idx, row in enumerate(rows, start=1):
            is_ok = row.get("ok", False)
        
            if not is_ok:
                status = "连接失败"
                status_color = colors.red
                fail_count += 1
            else:
                issues = build_row_issue_labels(
                    row, check_cpu, check_mem, check_disk,
                    cpu_threshold, mem_threshold, disk_threshold,
                )

                if issues:
                    status = f"告警({','.join(issues)})"
                    status_color = colors.orange
                    warning_count += 1
                else:
                    status = "正常"
                    status_color = colors.green
                    success_count += 1
        
            row_data = [
                str(idx),
                row.get("ip", ""),
                (row.get("uptime") or "未采集") if is_ok else "未采集",
            ]
            if check_cpu:
                row_data.append(f'{row["cpu"]}%' if is_ok and row.get("cpu") is not None else "-")
            if check_mem:
                row_data.append(f'{row["mem"]}%' if is_ok and row.get("mem") is not None else "-")
            if check_disk:
                row_data.append(f'{row["disk"]}%' if is_ok and row.get("disk") is not None else "-")
            row_data.append(status)
            table_data.append(row_data)

        # 计算页面可用宽度，让表格占满整个页面宽度
        page_width = info_page_width
        col_widths = [10*mm, 25*mm, 27*mm]
        if check_cpu:
            col_widths.append(16*mm)
        if check_mem:
            col_widths.append(16*mm)
        if check_disk:
            col_widths.append(24*mm)
        col_widths.append(24*mm)
        server_table = Table(table_data, colWidths=[page_width * weight / sum(col_widths) for weight in col_widths],
                             repeatRows=1, hAlign="LEFT")
    
        table_style = [
            ('FONT', (0, 1), (-1, -1), font_name, 9),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('FONT', (0, 0), (-1, 0), font_bold_name, 9),  # 表头字体加粗
            ('LINEBELOW', (0, 0), (-1, -1), .4, edge),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, band]),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('BACKGROUND', (0, 0), (-1, 0), ink),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ]
    
        # 设置状态列颜色
        status_col = len(headers) - 1
        for i in range(1, len(table_data)):
            row = table_data[i]
            if row[status_col] == "正常":
                table_style.append(('TEXTCOLOR', (status_col, i), (status_col, i), colors.green))
            elif "告警" in row[status_col]:
                table_style.append(('TEXTCOLOR', (status_col, i), (status_col, i), colors.orange))
            else:
                table_style.append(('TEXTCOLOR', (status_col, i), (status_col, i), colors.red))
    
        server_table.setStyle(TableStyle(table_style))
        elements.append(server_table)
        elements.append(Spacer(1, 5))
    
    # ========== 网关代理检测结果 ==========
    if proxy_results:
        section("网关代理检测结果", min_space=61)
        
        # 网关代理检测表格
        proxy_headers = ["序号", "服务器IP", "代理状态", "检测结果"]
        proxy_table_data = [proxy_headers]
        
        proxy_success_count = 0
        proxy_fail_count = 0
        
        for idx, result in enumerate(proxy_results, start=1):
            if result.get("success"):
                status = "正常"
                proxy_success_count += 1
            elif result.get("error"):
                status = "连接失败"
                proxy_fail_count += 1
            else:
                status = "异常"
                proxy_fail_count += 1
            
            output = result.get("output", "")
            if len(output) > 30:
                output = output[:30] + "..."
            
            row_data = [
                str(idx),
                result.get("ip", ""),
                status,
                Paragraph(escape(output or result.get("error") or "未包含成功关键词"), normal_style),
            ]
            proxy_table_data.append(row_data)
        
        proxy_col_widths = [
            20*mm,   # 序号
            35*mm,   # 服务器IP
            30*mm,   # 代理状态
            95*mm    # 检测结果
        ]
        proxy_table = Table(proxy_table_data, colWidths=[info_page_width * weight / sum(proxy_col_widths)
                                                    for weight in proxy_col_widths], repeatRows=1, hAlign="LEFT")
        
        proxy_table_style = [
            ('FONT', (0, 1), (-1, -1), font_name, 9),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('FONT', (0, 0), (-1, 0), font_bold_name, 9),
            ('LINEBELOW', (0, 0), (-1, -1), .4, edge),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, band]),
            ('TOPPADDING', (0, 0), (-1, -1), 3),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
            ('BACKGROUND', (0, 0), (-1, 0), ink),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ]
        
        # 设置状态列颜色
        for i in range(1, len(proxy_table_data)):
            row = proxy_table_data[i]
            if row[2] == "正常":
                proxy_table_style.append(('TEXTCOLOR', (2, i), (2, i), status_green))
            elif row[2] == "连接失败":
                proxy_table_style.append(('TEXTCOLOR', (2, i), (2, i), alert_red))
            else:
                proxy_table_style.append(('TEXTCOLOR', (2, i), (2, i), alert_amber))
        
        proxy_table.setStyle(TableStyle(proxy_table_style))
        elements.append(proxy_table)
        elements.append(Spacer(1, 4))
        elements.append(Paragraph(
            f"检测 {len(proxy_results)} 台　正常 {proxy_success_count} 台　异常 {proxy_fail_count} 台",
            normal_style,
        ))

    if show_resources:
        section("服务器巡检汇总")
        rate = f"　正常比例 {success_count / len(rows):.1%}" if rows else ""
        elements.append(Paragraph(
            f"巡检 {len(rows)} 台　正常 {success_count} 台　告警 {warning_count} 台"
            f"　连接失败 {fail_count} 台{rate}", normal_style,
        ))

    disk_change_lines = build_disk_change_lines(rows, check_disk=check_disk)
    if disk_change_lines:
        section("磁盘变更记录")
        for line in disk_change_lines:
            elements.append(Paragraph(escape(line), normal_style))
        elements.append(Spacer(1, 4))

    status_styles = {
        "正常": green_style,
        "有问题": red_style,
        "严重": red_style,
        "预警": ParagraphStyle("DatabaseWarning", parent=normal_style, textColor=colors.HexColor("#8A5600")),
        "待确认": ParagraphStyle("DatabasePending", parent=normal_style, textColor=colors.HexColor("#695722")),
        "未验证": ParagraphStyle("DatabaseUnverified", parent=normal_style, textColor=colors.HexColor("#695722")),
    }
    db_header = ParagraphStyle("DatabaseHeader", parent=normal_style, textColor=colors.white)
    db_meta = ParagraphStyle("DatabaseMeta", parent=normal_style, keepWithNext=True, spaceBefore=3, spaceAfter=3)

    def result_table(headers, data, widths, status_index=None):
        table_rows = [[Paragraph(escape(label), db_header) for label in headers]]
        for record in data:
            state = record[status_index] if status_index is not None else None
            table_rows.append([
                Paragraph(escape(str(value)), status_styles.get(state, normal_style) if index == status_index else normal_style)
                for index, value in enumerate(record)
            ])
        table = Table(table_rows, colWidths=[info_page_width * width for width in widths], repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), ink),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, band]),
            ("LINEBELOW", (0, 1), (-1, -1), 0.3, edge),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return table

    if database_summaries:
        section("数据库巡检记录", min_space=70 if len(database_summaries) > 1 else 55)
        for item in database_summaries:
            if len(database_summaries) > 1:
                label = f"实例 · {item['name']}（{item['engine_label']}）"
                elements.append(Paragraph(escape(label), db_meta))
            elements.append(result_table(
                ["检查项", "结果", "说明与证据"],
                [(check["item"], check["state"], check["detail"]) for check in item["checks"]],
                (.22, .13, .65), status_index=1,
            ))
        elements.append(Spacer(1, 4))
        section("数据库巡检汇总", min_space=55)
        elements.append(result_table(
            ["数据库实例", "类型", "结论", "正常", "问题", "待确认", "信息"],
            [(item["name"], item["engine_label"], item["status"], *item["totals"]) for item in database_summaries],
            (.24, .12, .14, .12, .12, .14, .12), status_index=2,
        ))
        elements.append(Spacer(1, 4))

    # 异常问题详情放在明细之后、签字之前。
    section("异常问题详情", min_space=55)
    abnormal_lines = build_abnormal_lines(
        rows, check_cpu=check_cpu, check_mem=check_mem, check_disk=check_disk,
        proxy_results=proxy_results, cpu_threshold=cpu_threshold,
        mem_threshold=mem_threshold, disk_threshold=disk_threshold,
    )
    database_issues = database_report_issues(database_summaries)
    if abnormal_lines:
        groups = []
        open_groups = {}
        for line in abnormal_lines:
            target, detail = line.split(": ", 1)
            targets = open_groups.get(detail)
            if targets is None or len(targets) >= 18:
                targets = []
                groups.append((targets, detail))
                open_groups[detail] = targets
            targets.append(target)
        elements.append(result_table(
            ["影响对象", "问题说明"],
            [("、".join(targets), detail) for targets, detail in groups],
            (.50, .50),
        ))
    if database_issues:
        if abnormal_lines:
            elements.append(Spacer(1, 6))
        elements.append(result_table(
            ["数据库实例", "结果", "问题说明"],
            database_issues, (.24, .14, .62), status_index=1,
        ))
    if not abnormal_lines and not database_issues:
        elements.append(Paragraph("本次巡检未发现异常问题", green_style))

    section("签字确认", min_space=44)
    sign_table = Table([["巡检人", "", "审核人", "", "日期", ""]],
                       colWidths=[info_page_width * part for part in (.10, .24, .10, .24, .08, .24)])
    sign_table.setStyle(TableStyle([
        ("FONT", (0, 0), (-1, 0), font_name, 10),
        ("TEXTCOLOR", (0, 0), (-1, 0), slate),
        ("VALIGN", (0, 0), (-1, 0), "BOTTOM"),
        ("TOPPADDING", (0, 0), (-1, 0), 5),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("LINEBELOW", (1, 0), (1, 0), .6, slate),
        ("LINEBELOW", (3, 0), (3, 0), .6, slate),
        ("LINEBELOW", (5, 0), (5, 0), .6, slate),
    ]))
    elements.append(sign_table)

    def set_report_metadata(canvas, _doc):
        canvas.setTitle(title)
        canvas.setAuthor(inspector or "")
        canvas.setSubject(project_name or title)
        canvas.saveState()
        canvas.setStrokeColor(edge)
        canvas.setLineWidth(.65)
        canvas.line(17*mm, 11*mm, A4[0]-17*mm, 11*mm)
        canvas.setFillColor(slate)
        canvas.setFont(font_name, 8)
        canvas.drawString(17*mm, 7*mm, title)
        canvas.drawRightString(A4[0]-17*mm, 7*mm, f"第 {canvas.getPageNumber()} 页")
        canvas.restoreState()

    try:
        doc.build(elements, onFirstPage=set_report_metadata, onLaterPages=set_report_metadata)
    except Exception as exc:
        LOG.error("巡检 PDF 报告写入失败 error_type=%s", type(exc).__name__)
        raise
    LOG.info("巡检 PDF 报告已生成 rows=%s", len(rows))
    return out_path

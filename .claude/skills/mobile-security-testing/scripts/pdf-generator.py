#!/usr/bin/env python3
"""Create final-report/mobile-security-report.pdf (and optionally .html) from findings.json."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Iterable
from xml.sax.saxutils import escape

from msec_common import (
    CONFIRMED, FALSE_POSITIVE, OBSERVATION, SEVERITIES, SKILL_ROOT, Assessment, StageError, emit, log, read_json,
    setup_logging,
)

try:
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFError, TTFont
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.platypus import (
        BaseDocTemplate, CondPageBreak, Frame, Image, KeepTogether, NextPageTemplate, PageBreak, PageTemplate, Paragraph, Spacer,
        Table, TableStyle,
    )
    from reportlab.platypus.tableofcontents import TableOfContents
except ImportError:
    sys.exit("ReportLab is not installed: python -m pip install -r requirements.txt")

NAVY, GREY, LIGHT, LINE = (colors.HexColor(c) for c in ("#14213D", "#5B6475", "#F3F5F9", "#D5DAE3"))
SEVERITY_COLOR = {"Critical": "#7B1E3A", "High": "#C0392B", "Medium": "#B9650B", "Low": "#2F6DB5", "Informational": "#5B6475"}
STATUS_COLOR = {"PASS": "#1E7D46", "FAIL": "#C0392B", "WARNING": "#B9650B", "NOT TESTED": "#5B6475", "BLOCKED": "#6A4C93"}
WIDTH = A4[0] - 40 * mm


def register_fonts() -> tuple[str, str]:
    """Prefer a Unicode font, so that non-Latin application names are readable."""
    folders = [Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts", Path("/usr/share/fonts/truetype/dejavu"),
               Path("/usr/share/fonts/dejavu"), Path("/System/Library/Fonts/Supplemental")]
    for folder in folders:
        for regular, bold in (("arial.ttf", "arialbd.ttf"), ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf"),
                              ("Arial.ttf", "Arial Bold.ttf")):
            if (folder / regular).is_file() and (folder / bold).is_file():
                try:
                    pdfmetrics.registerFont(TTFont("Report", folder / regular))
                    pdfmetrics.registerFont(TTFont("Report-Bold", folder / bold))
                except TTFError as exc:
                    log.warning("Font %s is not usable: %s", regular, exc)
                    continue
                pdfmetrics.registerFontFamily("Report", normal="Report", bold="Report-Bold", italic="Report",
                                              boldItalic="Report-Bold")
                return "Report", "Report-Bold"
    log.warning("No Unicode font found; non-Latin characters may be missing")
    return "Helvetica", "Helvetica-Bold"


class NumberedCanvas(Canvas):
    """Adds 'Page x of y', which needs the final page count."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._pages: list[dict[str, Any]] = []

    def showPage(self) -> None:
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        for number, state in enumerate(self._pages, 1):
            self.__dict__.update(state)
            if number > 1:
                self.setFont(Report.font, 8)
                self.setFillColor(GREY)
                self.drawRightString(A4[0] - 20 * mm, 11 * mm, f"Page {number} of {len(self._pages)}")
            super().showPage()
        super().save()


class Document(BaseDocTemplate):
    def __init__(self, path: Path, report: dict[str, Any]) -> None:
        apk = report["assessment"]["apk"]
        super().__init__(str(path), pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=22 * mm,
                         bottomMargin=20 * mm, title=f"Mobile security report - {apk['app_name']}",
                         author="mobile-security-testing skill", subject=apk["package_name"])
        self.app, self.sample = apk["app_name"], report["sample_data"]
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body", leftPadding=0,
                      rightPadding=0, topPadding=0, bottomPadding=0)
        self.addPageTemplates([PageTemplate("cover", [frame], onPage=self.cover_page),
                               PageTemplate("content", [frame], onPage=self.content_page)])

    def watermark(self, canvas: Canvas) -> None:
        if self.sample:
            canvas.saveState()
            canvas.setFont(Report.bold, 46)
            canvas.setFillColor(colors.Color(0.75, 0.2, 0.2, alpha=0.10))
            canvas.translate(A4[0] / 2, A4[1] / 2)
            canvas.rotate(52)
            canvas.drawCentredString(0, 0, "SAMPLE DATA - NOT REAL")
            canvas.restoreState()

    def cover_page(self, canvas: Canvas, _doc: Any) -> None:
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 62 * mm, A4[0], 62 * mm, stroke=0, fill=1)
        self.watermark(canvas)

    def content_page(self, canvas: Canvas, _doc: Any) -> None:
        self.watermark(canvas)
        canvas.setFont(Report.font, 8)
        canvas.setFillColor(GREY)
        canvas.drawString(20 * mm, A4[1] - 13 * mm, f"Mobile security report - {self.app}"[:90])
        canvas.drawString(20 * mm, 11 * mm, "Confidential" + (" - contains sample data" if self.sample else ""))
        canvas.setStrokeColor(LINE)
        canvas.line(20 * mm, A4[1] - 15 * mm, A4[0] - 20 * mm, A4[1] - 15 * mm)

    def afterFlowable(self, flowable: Any) -> None:
        level = getattr(flowable, "toc_level", None)
        if level is not None:
            anchor = f"section-{self.seq.nextf('toc')}"
            self.canv.bookmarkPage(anchor)
            self.canv.addOutlineEntry(flowable.getPlainText(), anchor, level, closed=level == 0)
            self.notify("TOCEntry", (level, escape(flowable.getPlainText()), self.page, anchor))


class Report:
    font, bold = "Helvetica", "Helvetica-Bold"

    def __init__(self, report: dict[str, Any], root: Path) -> None:
        self.r, self.root, self.story = report, root, []
        self.apk = report["assessment"]["apk"]
        self.stages = {s["stage"]: s for s in report["stages"]}

        def style(name: str, size: float, bold: bool = False, **kw: Any) -> ParagraphStyle:
            return ParagraphStyle(name, fontName=self.bold if bold else self.font, fontSize=size,
                                  leading=kw.pop("leading", size * 1.4), **kw)

        self.s = {
            "h1": style("h1", 17, True, textColor=NAVY, spaceAfter=8),
            "h2": style("h2", 12, True, textColor=NAVY, spaceBefore=10, spaceAfter=5),
            "body": style("body", 9.5, spaceAfter=5), "small": style("small", 8),
            "head": style("head", 8, True, textColor=colors.white),
            "label": style("label", 8.5, True, textColor=GREY, spaceBefore=3, keepWithNext=1),
            "bullet": style("bullet", 9.5, leftIndent=12, bulletIndent=2, spaceAfter=3),
            "cover": style("cover", 25, True, textColor=colors.white, leading=31),
            "cover2": style("cover2", 13, textColor=colors.white),
            "number": style("number", 18, True, textColor=colors.white, alignment=TA_CENTER, leading=22),
            "tile": style("tile", 8, textColor=colors.white, alignment=TA_CENTER),
            "toc0": style("toc0", 10.5, True, spaceBefore=5), "toc1": style("toc1", 9, leftIndent=14),
        }

    # ---- building blocks
    def add(self, *items: Any) -> None:
        for item in items:
            # keepWithNext would push a whole long table to the next page; this only avoids a lonely heading.
            if getattr(item, "toc_level", None) == 1:
                self.story.append(CondPageBreak(35 * mm))
            self.story.append(item)

    def p(self, text: Any, style: str = "body") -> Paragraph:
        return Paragraph(escape(str(text)).replace("\n", "<br/>"), self.s[style])

    def heading(self, text: str, level: int = 0) -> Paragraph:
        paragraph = self.p(text, "h1" if level == 0 else "h2")
        paragraph.toc_level = level
        return paragraph

    def section(self, text: str) -> None:
        self.add(PageBreak(), self.heading(text))

    def colored(self, text: str, palette: dict[str, str]) -> Paragraph:
        return Paragraph(f'<font color="{palette[text]}"><b>{escape(text).replace(" ", chr(160))}</b></font>',
                         self.s["small"])

    def table(self, header: list[str], rows: Iterable[list[Any]], widths: list[float], empty: str = "None.") -> None:
        body = [[c if isinstance(c, Paragraph) else self.p(c, "small") for c in row] for row in rows]
        if not body:
            self.add(self.p(empty))
            return
        table = Table([[self.p(h, "head") for h in header], *body], colWidths=[w * WIDTH for w in widths], repeatRows=1,
                      splitInRow=1)  # a long recommendation can be higher than a page
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        self.add(table, Spacer(1, 8))

    def facts(self, rows: list[tuple[str, Any]]) -> None:
        table = Table([[self.p(k, "label"), self.p("-" if v in (None, "", []) else v, "small")] for k, v in rows],
                      colWidths=[0.28 * WIDTH, 0.72 * WIDTH], splitInRow=1)
        table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                                   ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        self.add(table, Spacer(1, 8))

    def bullets(self, items: Iterable[Any], empty: str = "None.") -> None:
        items = list(items)
        self.add(*([Paragraph(escape(str(i)), self.s["bullet"], bulletText="\u2022") for i in items] or [self.p(empty)]))

    def stage_note(self, key: str, name: str) -> dict[str, Any] | None:
        """State how the stage ended; returns its data only if it produced results."""
        stage = self.stages.get(key)
        if stage is None:
            self.add(self.p(f"{name} was not run. The related checks are reported as NOT TESTED."))
            return None
        if stage["status"] in ("blocked", "failed"):
            self.add(self.p(f"{name} was {stage['status']} and gave no result."))
            self.bullets(stage["limitations"])
            return None
        source = {"live": "executed in this assessment", "imported": "imported from an existing report",
                  "mock": "SAMPLE DATA, no scan was executed"}[stage["mode"]]
        self.add(self.p(f"{stage['tool']} {stage['tool_version']} - status: {stage['status']}; {source}."))
        return stage["data"]

    def finding_table(self, stages: set[str]) -> None:
        if not any(self.stages.get(s, {}).get("status") in ("completed", "partial") for s in stages):
            self.add(self.p("No stage of this section gave a result, so no statement is possible."))
            return
        chosen = [f for f in self.r["findings"] if stages & {s["stage"] for s in f["sources"]}]
        self.table(["ID", "Severity", "Finding", "Component", "Verification"],
                   [[f["id"], self.colored(f["severity"], SEVERITY_COLOR), f["title"], f["component"], f["verification"]]
                    for f in chosen], [0.1, 0.14, 0.36, 0.22, 0.18], "The completed stages reported no finding.")

    def checks(self, prefixes: tuple[str, ...]) -> None:
        self.table(["Check", "Status", "Reason", "Evidence"],
                   [[c["title"], self.colored(c["status"], STATUS_COLOR), c["reason"], c["evidence"][:400] or "-"]
                    for c in self.r["checks"] if c["id"].startswith(prefixes)], [0.24, 0.12, 0.32, 0.32])

    # ---- sections
    def cover(self) -> None:
        a = self.r["assessment"]
        device = a.get("device") or {}
        self.add(Spacer(1, 2 * mm), self.p("Mobile Application Security Report", "cover"),
                 self.p(self.apk["app_name"], "cover2"), Spacer(1, 30 * mm))
        if self.r["sample_data"]:
            self.add(self.p("SAMPLE DATA: part of this report was produced from mock tool output to demonstrate the "
                            "format. It does not describe a real security assessment.", "h2"))
        self.facts([
            ("Application", self.apk["app_name"]), ("Package", self.apk["package_name"]),
            ("Version", f"{self.apk['version_name']} ({self.apk['version_code']})"), ("APK SHA-256", self.apk["sha256"]),
            ("Assessment date", a["created"]), ("Backend environment", a["scope"].get("environment", "unknown").replace("unknown", "not provided")),
            ("Test device", f"{device.get('manufacturer')} {device.get('model')}, Android {device.get('android_version')}"
             if device else "No device was inspected"),
            ("Report version", self.r["report_version"]), ("Report generated", self.r["generated"])])

    def contents(self) -> None:
        toc = TableOfContents(levelStyles=[self.s["toc0"], self.s["toc1"]], dotsMinLevel=0)
        self.add(NextPageTemplate("content"), PageBreak(), self.p("Table of contents", "h1"), toc)

    def severity_overview(self) -> None:
        tiles = Table([[self.p(n, "number") for n in self.r["counts"].values()],
                       [self.p(s, "tile") for s in self.r["counts"]]], colWidths=[WIDTH / 5] * 5)
        tiles.setStyle(TableStyle([("BACKGROUND", (i, 0), (i, 1), colors.HexColor(SEVERITY_COLOR[s]))
                                   for i, s in enumerate(SEVERITIES)] + [("INNERGRID", (0, 0), (-1, -1), 0, colors.white),
                                  ("LINEAFTER", (0, 0), (-2, -1), 3, colors.white), ("BOTTOMPADDING", (0, 1), (-1, 1), 6)]))
        self.add(tiles, Spacer(1, 10))
        counts = self.r["status_counts"]
        top, chart = max([*counts.values(), 1]), Drawing(WIDTH, 5 * 17 + 4)
        for row, (status, number) in enumerate(counts.items()):
            y = (4 - row) * 17 + 4
            chart.add(String(0, y + 3, status, fontName=self.font, fontSize=8, fillColor=GREY))
            chart.add(Rect(70, y, max((WIDTH - 110) * number / top, 0.5), 11, strokeWidth=0,
                           fillColor=colors.HexColor(STATUS_COLOR[status])))
            chart.add(String(76 + (WIDTH - 110) * number / top, y + 2, str(number), fontName=self.bold, fontSize=8))
        self.add(KeepTogether([self.p("Security checks by status", "label"), chart]))

    def executive(self) -> None:
        self.section("1. Executive summary")
        verified = self.r["by_verification"]
        if self.r["executive_summary"]:
            self.add(self.p(self.r["executive_summary"]))
        self.add(self.p(
            f"The assessment produced {self.r['total']} finding(s): {verified[CONFIRMED]} confirmed, "
            f"{verified['Potential vulnerability']} potential and {verified[OBSERVATION]} informational. "
            f"{verified[FALSE_POSITIVE]} false-positive candidate(s) are listed but not counted. "
            f"{self.r['status_counts']['NOT TESTED'] + self.r['status_counts']['BLOCKED']} of {len(self.r['checks'])} "
            "checks could not be completed, so the result does not cover the whole application."))
        self.severity_overview()
        self.add(self.p("This report gives no overall security score, because no scoring method was agreed for the "
                        "assessment. Severity describes the possible impact; verification describes the certainty."))

    def scope(self) -> None:
        self.section("2. Assessment scope")
        scope, a = self.r["assessment"]["scope"], self.apk
        self.add(self.heading("2.1 Application analysed", 1))
        self.facts([("File", a["file_name"]), ("Size", f"{a['size_bytes'] / 1048576:.1f} MB"),
                    ("Minimum / target SDK", f"{a['min_sdk']} / {a['target_sdk']}"), ("Launcher activity", a["launcher_activity"]),
                    ("Native ABIs", ", ".join(a["native_abis"])), ("Scope statement", scope.get("statement")),
                    ("Backend in scope", ", ".join(scope.get("target_urls") or []))])
        device = self.r["assessment"].get("device")
        self.add(self.heading("2.2 Android device", 1))
        if device:
            self.facts([(k.replace("_", " ").capitalize(), v) for k, v in device.items()])
        else:
            self.add(self.p("No device was inspected."))
        self.add(self.heading("2.3 Tools and stages", 1))
        self.table(["Stage", "Tool", "Version", "Status", "Source"],
                   [[s["name"], s["tool"], *(("-", s["status"], "-") if s["status"] in ("blocked", "failed") else
                     (s["tool_version"], s["status"], s["mode"]))] for s in self.r["stages"]]
                   + [[name, "-", "-", "not run", "-"] for name in self.r["stages_not_run"]], [0.3, 0.26, 0.18, 0.14, 0.12])
        done = [c["title"] for c in self.r["checks"] if c["status"] in ("PASS", "FAIL", "WARNING")]
        self.add(self.heading("2.4 Tests performed", 1))
        self.bullets(done)
        self.add(self.heading("2.5 Tests not performed", 1))
        groups: dict[tuple[str, str], list[str]] = {}
        for c in self.r["checks"]:
            if c["status"] in ("NOT TESTED", "BLOCKED"):
                groups.setdefault((c["status"], c["reason"]), []).append(c["title"])
        self.table(["Status", "Reason", "Checks"], [[self.colored(status, STATUS_COLOR), reason, "\n".join(titles)]
                                                    for (status, reason), titles in groups.items()], [0.14, 0.43, 0.43])
        self.add(self.heading("2.6 Limitations", 1))
        self.bullets(self.r["limitations"])

    def static(self) -> None:
        self.section("3. Static analysis results")
        self.add(self.heading("3.1 MobSF summary", 1))
        data = self.stage_note("mobsf", "MobSF static analysis")
        if data:
            self.facts([("Findings by severity", ", ".join(f"{k}: {v}" for k, v in data["severity_counts"].items())),
                        ("Trackers", ", ".join(map(str, data["trackers"]))), ("Domains in code", ", ".join(data["domains"][:40])),
                        ("SBOM entries", len(data["sbom_versioned"]))])
        self.add(self.heading("3.2 Manifest and static checks", 1))
        self.checks(("STATIC-",))
        self.add(self.heading("3.3 Permissions", 1))
        self.bullets(self.apk["permissions"], "No permission is requested.")
        # Data-bearing and rare types first, so that hundreds of activities cannot hide them.
        rank = ["content provider", "service", "broadcast receiver", "activity"]
        exported = sorted((c for c in self.apk["components"] if c["exported"]),
                          key=lambda c: (rank.index(c["type"]), bool(c["permission"])))
        self.add(self.heading(f"3.4 Exported components ({len(exported)})", 1))
        self.table(["Type", "Component", "Permission", "Intent actions"],
                   [[c["type"] + ("" if c["enabled"] else " (disabled)"), c["name"], c["permission"] or c["read_permission"] or "none",
                     ", ".join(sorted({a for f in c["intent_filters"] for a in f["actions"] if a})[:5]) or "-"]
                    for c in exported[:40]], [0.15, 0.4, 0.2, 0.25])
        if len(exported) > 40:
            self.add(self.p(f"{len(exported) - 40} more components are listed in findings.json."))
        self.add(self.heading("3.5 Dependencies", 1))
        self.stage_note("dependencies", "The dependency lookup")
        self.checks(("DEP-",))
        libraries = self.apk["libraries"]
        self.table(["Library", "Version"], [[k, v] for k, v in sorted(libraries.items())[:60]], [0.7, 0.3],
                   "No library version could be identified from the APK metadata.")
        self.add(self.p("An old version is not reported as vulnerable unless an advisory names it."))
        self.add(self.heading("3.6 Issues identified by static analysis", 1))
        self.finding_table({"static", "mobsf", "dependencies"})

    def runtime(self) -> None:
        self.section("4. Runtime analysis results")
        self.add(self.heading("4.1 ADB inspection", 1))
        data = self.stage_note("adb", "ADB inspection")
        if data and data.get("package"):
            package, run_info = data["package"], data.get("launch") or {}
            self.facts([("Installed version", f"{package['version_name']} ({package['version_code']})"),
                        ("Installer", package["installer"]), ("Flags", " ".join(package["flags"])),
                        ("Granted permissions", ", ".join(package["granted_permissions"])),
                        ("Startup time", f"{run_info['total_time_ms']} ms" if run_info.get("total_time_ms") else None)])
        self.checks(("ADB-",))
        shot = self.root / "screenshots" / "launch.png"
        if data and data.get("launch") and shot.is_file():
            image = Image(str(shot))
            image._restrictSize(60 * mm, 95 * mm)
            self.add(KeepTogether([self.p("Screen after launch", "label"), image]))
        self.add(self.heading("4.2 Frida results", 1))
        data = self.stage_note("frida", "Frida runtime analysis")
        if data:
            self.facts([("Observation time", f"{data['seconds']} s"),
                        ("Events", ", ".join(f"{k}: {v}" for k, v in data["event_counts"].items()))])
        self.checks(("RT-",))
        self.add(self.heading("4.3 Runtime issues", 1))
        self.finding_table({"adb", "frida"})

    def network(self) -> None:
        self.section("5. Network security results")
        self.add(self.heading("5.1 ZAP scan summary and observed traffic", 1))
        data = self.stage_note("zap", "ZAP traffic analysis")
        if data:
            self.facts([("Requests observed", data["requests"]), ("HTTPS / HTTP", f"{data['https']} / {data['http']}"),
                        ("ZAP alerts (raw)", data["alerts"])])
            self.table(["Host", "Requests"], [[h, n] for h, n in list(data["hosts"].items())[:40]], [0.75, 0.25])
        self.add(self.heading("5.2 Test cases and active scan", 1))
        self.stage_note("zap-tests", "The happy, negative and edge tests")
        self.stage_note("zap-active", "The active scan (separate approval required)")
        self.add(self.heading("5.3 TLS observations and security checks", 1))
        self.checks(("NET-",))
        self.add(self.heading("5.4 Backend findings", 1))
        self.add(self.p("These findings concern the server and not the application package."))
        if data is None:
            self.add(self.p("ZAP did not analyse traffic, so no statement is possible."))
        backend = [f for f in self.r["findings"] if f["layer"] == "backend"]
        self.table(["ID", "Severity", "Finding", "Host"],
                   [[f["id"], self.colored(f["severity"], SEVERITY_COLOR), f["title"], f["component"]] for f in backend],
                   [0.1, 0.15, 0.5, 0.25], "No backend finding is recorded.")
        self.add(self.heading("5.5 Traffic that was not inspected", 1))
        refused = (data or {}).get("refused_tls")
        self.add(self.p(
            "ZAP did not analyse traffic, so no statement is possible." if data is None else
            "The number of refused TLS connections is unknown." if refused is None else
            f"{refused} TLS connection(s) were refused by the client and could not be inspected. Certificate pinning was "
            "not bypassed. Traffic that avoids the proxy cannot be detected by ZAP."))

    def test_cases(self) -> None:
        self.section("6. Test cases by stage")
        order = ("PASS", "FAIL", "WARNING", "BLOCKED", "NOT TESTED")
        self.table(["Stage", *order], [[s["title"], *(str(s["counts"][k]) for k in order)] for s in self.r["test_stages"]],
                   [0.38, 0.11, 0.11, 0.14, 0.13, 0.13])
        for number, stage in enumerate(self.r["test_stages"], 1):
            self.add(self.heading(f"6.{number} {stage['title']}", 1), self.p(stage["purpose"]))
            self.table(["ID", "Test case", "Expected", "Result", "Actual"],
                       [[c["id"], c["title"], c["expected"], self.colored(c["status"], STATUS_COLOR), c["reason"][:300]] for c in stage["cases"]],
                       [0.09, 0.25, 0.23, 0.12, 0.31])

    def details(self) -> None:
        self.section("7. Detailed findings")
        if not self.r["findings"]:
            self.add(self.p("No finding was recorded."))
        for f in self.r["findings"]:
            title = self.heading(f"{f['id']}  {f['title']}", 1)
            cvss = f"{f['cvss']['score']} ({f['cvss']['vector']})" if f["cvss"] else "Not scored (insufficient information)"
            head = Table([[self.colored(f["severity"], SEVERITY_COLOR), self.p(f["verification"], "small"),
                           self.p(f"{f['category']} / {f['layer']}", "small")]], colWidths=[WIDTH / 3] * 3)
            head.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("LINEBEFORE", (0, 0), (0, 0), 4,
                                      colors.HexColor(SEVERITY_COLOR[f["severity"]])), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
            self.add(KeepTogether([title, head, self.p("Affected component", "label"), self.p(f["component"])]))
            evidence = "\n".join(f"[{s['tool']}] {s['evidence']}" for s in f["sources"])
            fields = [("Description", f["description"]), ("Evidence", evidence), ("Risk", f["risk"]),
                      ("Recommended remediation", f["remediation"]), ("CVSS 3.1", cvss)]
            if f["triage"]:
                before = f["triage"]["before"]
                fields.append(("Analyst review", f"{f['triage']['rationale']} (tool rating: {before['severity']}, "
                                                 f"{before['verification']})"))
            if f["references"]:
                fields.append(("References", ", ".join(f["references"])))
            for label, text in fields:
                self.add(self.p(label, "label"), self.p(text))
            self.add(Spacer(1, 6))

    def final(self) -> None:
        self.section("8. Final assessment")
        real = [f for f in self.r["findings"] if f["verification"] not in (FALSE_POSITIVE, OBSERVATION)
                and f["severity"] != "Informational"]
        major = [f for f in real if f["severity"] in ("Critical", "High")]
        self.add(self.heading("8.1 Major security risks", 1))
        self.bullets((f"{f['id']} {f['title']} ({f['severity']}, {f['verification'].lower()})" for f in major),
                     "No critical or high finding was recorded in the completed checks.")
        self.add(self.heading("8.2 Remediation priorities", 1))
        self.table(["Order", "ID", "Severity", "Action"],
                   [[i, f["id"], self.colored(f["severity"], SEVERITY_COLOR), f["remediation"]] for i, f in enumerate(real[:20], 1)],
                   [0.08, 0.12, 0.15, 0.65])
        self.add(self.heading("8.3 Tests that need manual validation", 1))
        potential = [f"{f['id']}: confirm or reject \"{f['title']}\"" for f in real if f["verification"] != CONFIRMED]
        self.bullets([*self.r["manual_tests"], *potential])
        self.add(self.heading("8.4 Assessment limitations", 1))
        self.add(self.p("The results are valid for the assessed APK file and the flows that were exercised. Checks marked "
                        "NOT TESTED or BLOCKED say nothing about security. The full list is in section 2."))

    def build(self, target: Path) -> None:
        for step in (self.cover, self.contents, self.executive, self.scope, self.static, self.runtime, self.network,
                     self.test_cases, self.details, self.final):
            step()
        Document(target, self.r).multiBuild(self.story, canvasmaker=NumberedCanvas)


def render_html(report: dict[str, Any], target: Path, template: Path) -> None:
    try:
        from jinja2 import Environment, FileSystemLoader, StrictUndefined
    except ImportError as exc:
        raise StageError("Jinja2 is not installed: python -m pip install -r requirements.txt") from exc
    env = Environment(loader=FileSystemLoader(template.parent), autoescape=True, undefined=StrictUndefined)
    target.write_text(env.get_template(template.name).render(r=report, severity_color=SEVERITY_COLOR,
                                                             status_color=STATUS_COLOR), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assessment", type=Path)
    parser.add_argument("--html", action="store_true", help="also write mobile-security-report.html")
    parser.add_argument("--template", type=Path, default=SKILL_ROOT / "templates" / "security-report-template.html")
    args = parser.parse_args(argv)
    setup_logging()
    try:
        assessment = Assessment(args.assessment)
        setup_logging(assessment.root / "logs" / "pdf-generator.log")
        source = assessment.root / "final-report" / "findings.json"
        if not source.is_file():
            raise StageError("final-report/findings.json is missing; run findings-processor.py first")
        report, output = read_json(source), source.with_name("mobile-security-report.pdf")
        Report.font, Report.bold = register_fonts()
        Report(report, assessment.root).build(output)
        files = [str(output)]
        if args.html:
            render_html(report, output.with_suffix(".html"), args.template)
            files.append(str(output.with_suffix(".html")))
    except StageError as exc:
        log.error("%s", exc)
        return 1
    emit({"files": files, "findings": report["total"], "sample_data": report["sample_data"]})
    return 0


if __name__ == "__main__":
    sys.exit(main())

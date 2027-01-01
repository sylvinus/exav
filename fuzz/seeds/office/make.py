#!/usr/bin/env python3
"""make.py OUT: the seeds of the office_* fuzz targets, one per feature.

OUT/office_{docx,xlsx,pptx}/NAME holds the parts of a package as
fuzz/fuzz_targets/office_check.rs reads them: a line `@@@ part name`, then its
bytes. OUT/office_package/NAME holds the same parts zipped, behind the byte that
picks the format. The package ones carry only the parts given and the root
relationships: what the structured targets add is theirs.
"""
import io
import pathlib
import struct
import sys
import zipfile
import zlib

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
P = "http://schemas.openxmlformats.org/presentationml/2006/main"
A = "http://schemas.openxmlformats.org/drawingml/2006/main"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
C = "http://schemas.openxmlformats.org/drawingml/2006/chart"
DGM = "http://schemas.openxmlformats.org/drawingml/2006/diagram"
WP = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
PIC = "http://schemas.openxmlformats.org/drawingml/2006/picture"
XDR = "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing"
DSP = "http://schemas.microsoft.com/office/drawing/2008/diagram"


def png():
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    rows = b"".join(b"\x00" + bytes([200, 40, 40]) * 8 for _ in range(8))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def emf():
    """A header, a brush, a rectangle and the end record."""
    def record(kind, data):
        return struct.pack("<II", kind, 8 + len(data)) + data

    header = struct.pack("<4i4iIIIIHHIII2i2i", 0, 0, 99, 99, 0, 0, 2645, 2645,
                         0x464D4520, 0x10000, 0, 4, 2, 0, 0, 0, 0, 1920, 1080, 508, 286)
    records = [
        record(39, struct.pack("<IIII", 1, 0, 0x3060C0, 0)),
        record(37, struct.pack("<I", 1)),
        record(43, struct.pack("<4i", 10, 10, 90, 90)),
        record(14, struct.pack("<III", 0, 16, 20)),
    ]
    body = b"".join(records)
    size = 8 + len(header) + len(body)
    header = header[:40] + struct.pack("<I", size) + header[44:]
    return record(1, header) + body


def x(root, ns, body, extra=""):
    spaces = " ".join(f'xmlns:{k}="{v}"' for k, v in ns.items())
    return f"<{root} {spaces}{extra}>{body}</{root}>".encode()


# Word -----------------------------------------------------------------------

def p(text="text", ppr="", rpr=""):
    return f"<w:p><w:pPr>{ppr}</w:pPr><w:r><w:rPr>{rpr}</w:rPr><w:t>{text}</w:t></w:r></w:p>"


def document(body, sect=""):
    ns = {"w": W, "r": R, "wp": WP, "a": A, "pic": PIC, "c": C, "dgm": DGM}
    size = '<w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="720" w:bottom="720" w:left="720" w:right="720"/>'
    return x("w:document", ns, f"<w:body>{body}<w:sectPr>{sect}{size}</w:sectPr></w:body>")


def cell(text, props=""):
    return f'<w:tc><w:tcPr><w:tcW w:w="2000" w:type="dxa"/>{props}</w:tcPr>{p(text)}</w:tc>'


def graphic(uri, data):
    return f'<a:graphic><a:graphicData uri="{uri}">{data}</a:graphicData></a:graphic>'


def picture(rid):
    return graphic(PIC, f'<pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="i"/><pic:cNvPicPr/></pic:nvPicPr>'
                   f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
                   '<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="914400" cy="914400"/></a:xfrm>'
                   '<a:prstGeom prst="rect"/></pic:spPr></pic:pic>')


def inline(data):
    return (f'<w:p><w:r><w:drawing><wp:inline><wp:extent cx="2743200" cy="1828800"/>'
            f'<wp:docPr id="1" name="d"/>{data}</wp:inline></w:drawing></w:r></w:p>')


def floating(data, wrap):
    return ('<w:p><w:r><w:drawing><wp:anchor simplePos="0" relativeHeight="1" behindDoc="0" locked="0" '
            'layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/>'
            '<wp:positionH relativeFrom="column"><wp:posOffset>914400</wp:posOffset></wp:positionH>'
            '<wp:positionV relativeFrom="paragraph"><wp:posOffset>0</wp:posOffset></wp:positionV>'
            f'<wp:extent cx="1828800" cy="914400"/>{wrap}<wp:docPr id="2" name="f"/>{data}'
            '</wp:anchor></w:drawing></w:r></w:p>')


def chart(kind="barChart", extra='<c:barDir val="col"/>'):
    series = "".join(
        f'<c:ser><c:idx val="{i}"/><c:order val="{i}"/><c:tx><c:v>s{i}</c:v></c:tx>'
        '<c:cat><c:strLit><c:ptCount val="3"/><c:pt idx="0"><c:v>a</c:v></c:pt><c:pt idx="1"><c:v>b</c:v></c:pt>'
        '<c:pt idx="2"><c:v>c</c:v></c:pt></c:strLit></c:cat>'
        f'<c:val><c:numLit><c:ptCount val="3"/><c:pt idx="0"><c:v>{i + 1}</c:v></c:pt>'
        '<c:pt idx="1"><c:v>-2</c:v></c:pt><c:pt idx="2"><c:v>5</c:v></c:pt></c:numLit></c:val></c:ser>'
        for i in range(2))
    return x("c:chartSpace", {"c": C, "a": A, "r": R},
             f'<c:chart><c:plotArea><c:layout/><c:{kind}>{extra}{series}<c:axId val="1"/><c:axId val="2"/>'
             f'</c:{kind}><c:catAx><c:axId val="1"/><c:crossAx val="2"/></c:catAx>'
             '<c:valAx><c:axId val="2"/><c:crossAx val="1"/></c:valAx></c:plotArea><c:legend/></c:chart>')


def smartart(folder):
    point = lambda i, t: (f'<dgm:pt modelId="{i}"><dgm:prSet/><dgm:spPr/><dgm:t><a:bodyPr/><a:p><a:r>'
                          f'<a:t>{t}</a:t></a:r></a:p></dgm:t></dgm:pt>')
    data = x("dgm:dataModel", {"dgm": DGM, "a": A},
             f'<dgm:ptLst><dgm:pt modelId="0" type="doc"/>{point(1, "one")}{point(2, "two")}</dgm:ptLst>'
             '<dgm:cxnLst><dgm:cxn modelId="3" srcId="0" destId="1" srcOrd="0" destOrd="0"/>'
             '<dgm:cxn modelId="4" srcId="0" destId="2" srcOrd="1" destOrd="0"/></dgm:cxnLst>')
    shape = ('<dsp:sp modelId="1"><dsp:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="914400" cy="457200"/></a:xfrm>'
             '<a:prstGeom prst="roundRect"/><a:solidFill><a:srgbClr val="4472C4"/></a:solidFill></dsp:spPr>'
             '<dsp:txBody><a:bodyPr/><a:p><a:r><a:t>one</a:t></a:r></a:p></dsp:txBody></dsp:sp>')
    return {
        f"{folder}/diagrams/data1.xml": data,
        f"{folder}/diagrams/layout1.xml": x("dgm:layoutDef", {"dgm": DGM},
                                            '<dgm:layoutNode name="d"><dgm:alg type="lin"/></dgm:layoutNode>'),
        f"{folder}/diagrams/quickStyle1.xml": x("dgm:styleDef", {"dgm": DGM}, ""),
        f"{folder}/diagrams/colors1.xml": x("dgm:colorsDef", {"dgm": DGM}, ""),
        f"{folder}/diagrams/drawing1.xml": x("dsp:drawing", {"dsp": DSP, "a": A},
                                             f"<dsp:spTree>{shape}</dsp:spTree>"),
    }


DIAGRAM_REF = graphic(DGM, '<dgm:relIds r:dm="r_data1" r:lo="r_layout1" r:qs="r_quickStyle1" r:cs="r_colors1"/>')
CHART_REF = graphic(C, '<c:chart r:id="r_chart1"/>')


def docx():
    def doc(body, sect="", **parts):
        return {"word/document.xml": document(body, sect), **parts}

    styles = x("w:styles", {"w": W},
               '<w:style w:type="paragraph" w:styleId="H"><w:name w:val="heading 1"/><w:basedOn w:val="N"/>'
               '<w:rPr><w:b/><w:sz w:val="40"/></w:rPr></w:style>'
               '<w:style w:type="paragraph" w:styleId="N"><w:name w:val="Normal"/></w:style>')
    numbering = x("w:numbering", {"w": W},
                  '<w:abstractNum w:abstractNumId="0">' + "".join(
                      f'<w:lvl w:ilvl="{i}"><w:start w:val="1"/><w:numFmt w:val="decimal"/>'
                      f'<w:lvlText w:val="%{i + 1}."/><w:pPr><w:ind w:left="{720 * (i + 1)}" w:hanging="360"/></w:pPr></w:lvl>'
                      for i in range(3)) + '</w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>')
    grid = '<w:tblGrid><w:gridCol w:w="2000"/><w:gridCol w:w="2000"/></w:tblGrid>'
    table = (f'<w:tbl><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="8"/><w:insideH w:val="double" w:sz="4"/>'
             f'</w:tblBorders></w:tblPr>{grid}<w:tr><w:trPr><w:tblHeader/></w:trPr>{cell("a")}{cell("b")}</w:tr>'
             f'<w:tr>{cell("c")}{cell("d")}</w:tr></w:tbl>')
    merged = (f'<w:tbl>{grid}<w:tr>{cell("span", "<w:gridSpan w:val=\"2\"/>")}</w:tr>'
              f'<w:tr>{cell("down", "<w:vMerge w:val=\"restart\"/>")}{cell("x")}</w:tr>'
              f'<w:tr>{cell("", "<w:vMerge/>")}<w:tc>{table}{p()}</w:tc></w:tr></w:tbl>')
    note = lambda tag: x(f"w:{tag}s", {"w": W}, f'<w:{tag} w:id="1">{p("note")}</w:{tag}>')
    headers = ('<w:headerReference w:type="default" r:id="r_header1"/>'
               '<w:footerReference w:type="default" r:id="r_footer1"/>')
    field = '<w:fldSimple w:instr="PAGE"><w:r><w:t>1</w:t></w:r></w:fldSimple>'
    return {
        "text": doc(p("Heading", '<w:pStyle w:val="H"/>') + p("Body " * 80, '<w:jc w:val="both"/>'),
                    **{"word/styles.xml": styles}),
        "tables": doc(table + p()),
        "merged": doc(merged + p()),
        "headers": doc(p("a") + p("b", "<w:pageBreakBefore/>"), headers, **{
            "word/header1.xml": x("w:hdr", {"w": W}, p("head") + table),
            "word/footer1.xml": x("w:ftr", {"w": W}, f"<w:p>{field}</w:p>")}),
        "notes": doc('<w:p><w:r><w:t>a</w:t></w:r><w:r><w:footnoteReference w:id="1"/></w:r>'
                     '<w:r><w:endnoteReference w:id="1"/></w:r></w:p>',
                     **{"word/footnotes.xml": note("footnote"), "word/endnotes.xml": note("endnote")}),
        "lists": doc("".join(p(f"item {i}", f'<w:numPr><w:ilvl w:val="{i % 3}"/><w:numId w:val="1"/></w:numPr>')
                             for i in range(6)), **{"word/numbering.xml": numbering}),
        "floats": doc(floating(picture("r_image1"), "<wp:wrapSquare wrapText=\"bothSides\"/>")
                      + p("around " * 60) + floating(picture("r_image1"), "<wp:wrapTopAndBottom/>") + p("after " * 30),
                      **{"word/media/image1.png": png()}),
        "columns": doc(p("column " * 200), '<w:cols w:num="3" w:space="360" w:sep="1"/>'),
        "chart": doc(inline(CHART_REF) + p(), **{"word/charts/chart1.xml": chart()}),
        "smartart": doc(inline(DIAGRAM_REF) + p(), **smartart("word")),
        "emf": doc(inline(picture("r_image1")) + p(), **{"word/media/image1.emf": emf()}),
        "rtl": doc(p("\u05e9\u05dc\u05d5\u05dd abc \u0645\u0631\u062d\u0628\u0627 " * 8, "<w:bidi/>", "<w:rtl/>")),
    }


# Excel ----------------------------------------------------------------------

def sheet(rows, after="", before=""):
    return x("worksheet", {"r": R}, f"{before}<sheetData>{rows}</sheetData>{after}", f' xmlns="{S}"')


def rows(n=8, cols="ABCD"):
    return "".join(f'<row r="{r}">' + "".join(
        f'<c r="{c}{r}"><v>{(r * 7 + i * 3) % 11}</v></c>' for i, c in enumerate(cols)) + "</row>"
        for r in range(1, n + 1))


def xlsx():
    def book(body, **parts):
        return {"xl/worksheets/sheet1.xml": body, **parts}

    styles = x("styleSheet", {},
               '<numFmts count="1"><numFmt numFmtId="164" formatCode="[Red]#,##0.00;(0);-;@"/></numFmts>'
               '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="18"/></font></fonts>'
               '<fills count="2"><fill><patternFill patternType="none"/></fill>'
               '<fill><patternFill patternType="solid"><fgColor rgb="FFFFCC00"/></patternFill></fill></fills>'
               '<borders count="2"><border/><border><left style="thick"/><bottom style="double"/></border></borders>'
               '<cellXfs count="2"><xf/><xf numFmtId="164" fontId="1" fillId="1" borderId="1">'
               '<alignment wrapText="1" textRotation="45" horizontal="center"/></xf></cellXfs>'
               '<dxfs count="1"><dxf><fill><patternFill><bgColor rgb="FFFF0000"/></patternFill></fill></dxf></dxfs>',
               f' xmlns="{S}"')
    strings = x("sst", {}, "<si><t>shared text</t></si><si><r><rPr><b/></rPr><t>rich</t></r></si>", f' xmlns="{S}"')
    conditional = "".join(
        f'<conditionalFormatting sqref="A1:D8">{rule}</conditionalFormatting>' for rule in [
            '<cfRule type="cellIs" dxfId="0" priority="1" operator="greaterThan"><formula>5</formula></cfRule>',
            '<cfRule type="expression" dxfId="0" priority="2"><formula>MOD(ROW(),2)=0</formula></cfRule>',
            '<cfRule type="colorScale" priority="3"><colorScale><cfvo type="min"/><cfvo type="max"/>'
            '<color rgb="FFFF0000"/><color rgb="FF00FF00"/></colorScale></cfRule>',
            '<cfRule type="dataBar" priority="4"><dataBar><cfvo type="min"/><cfvo type="max"/>'
            '<color rgb="FF638EC6"/></dataBar></cfRule>',
            '<cfRule type="iconSet" priority="5"><iconSet iconSet="3Arrows"><cfvo type="percent" val="0"/>'
            '<cfvo type="percent" val="33"/><cfvo type="percent" val="67"/></iconSet></cfRule>',
        ])
    anchor = lambda data: x("xdr:wsDr", {"xdr": XDR, "a": A, "r": R, "c": C},
                            '<xdr:twoCellAnchor><xdr:from><xdr:col>1</xdr:col><xdr:colOff>0</xdr:colOff>'
                            '<xdr:row>1</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from><xdr:to><xdr:col>6</xdr:col>'
                            '<xdr:colOff>0</xdr:colOff><xdr:row>12</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:to>'
                            f'{data}<xdr:clientData/></xdr:twoCellAnchor>')
    frame = ('<xdr:graphicFrame><xdr:nvGraphicFramePr><xdr:cNvPr id="1" name="c"/><xdr:cNvGraphicFramePr/>'
             f'</xdr:nvGraphicFramePr><xdr:xfrm/>{CHART_REF}</xdr:graphicFrame>')
    pic = ('<xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="i"/><xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill>'
           '<a:blip r:embed="r_image1"/></xdr:blipFill><xdr:spPr/></xdr:pic>')
    drawing_ref = '<drawing r:id="r_drawing1"/>'
    cells = ('<row r="1" ht="40" customHeight="1"><c r="A1" t="s" s="1"><v>0</v></c><c r="B1" t="s"><v>1</v></c>'
             '<c r="C1" t="inlineStr"><is><t>inline</t></is></c><c r="D1" t="b"><v>1</v></c>'
             '<c r="E1" t="e"><v>#REF!</v></c><c r="F1" s="1"><f>SUM(A2:D2)</f><v>-1234.5</v></c></row>')
    return {
        "cells": book(sheet(cells), **{"xl/styles.xml": styles, "xl/sharedStrings.xml": strings}),
        "merged": book(sheet(rows(), '<mergeCells count="2"><mergeCell ref="A1:C2"/><mergeCell ref="D3:D8"/></mergeCells>',
                             '<sheetViews><sheetView workbookViewId="0"><pane xSplit="1" ySplit="1" state="frozen"/>'
                             '</sheetView></sheetViews><cols><col min="1" max="2" width="30" customWidth="1"/>'
                             '<col min="3" max="3" hidden="1"/></cols>')),
        "conditional": book(sheet(rows(), conditional), **{"xl/styles.xml": styles}),
        "tables": book(sheet(rows(), '<autoFilter ref="A1:D8"/><hyperlinks><hyperlink ref="A2" location="S1!A1"/></hyperlinks>')),
        "chart": book(sheet(rows(), drawing_ref), **{"xl/drawings/drawing1.xml": anchor(frame),
                                                     "xl/charts/chart1.xml": chart()}),
        "lines": book(sheet(rows(), drawing_ref), **{"xl/drawings/drawing1.xml": anchor(frame),
                                                     "xl/charts/chart1.xml": chart("lineChart", "")}),
        "emf": book(sheet(rows(2), drawing_ref), **{"xl/drawings/drawing1.xml": anchor(pic),
                                                    "xl/media/image1.emf": emf()}),
        "sheets": book(sheet(rows(2)), **{"xl/worksheets/sheet2.xml": sheet(rows(3))}),
    }


# PowerPoint -----------------------------------------------------------------

PNS = {"p": P, "a": A, "r": R, "c": C, "dgm": DGM}


def shape(n, ph="", text="text", x0=0, prst="rect", body=""):
    xfrm = f'<a:xfrm><a:off x="{x0}" y="914400"/><a:ext cx="3657600" cy="1828800"/></a:xfrm><a:prstGeom prst="{prst}"/>'
    return (f'<p:sp><p:nvSpPr><p:cNvPr id="{n}" name="s{n}"/><p:cNvSpPr/><p:nvPr>{ph}</p:nvPr></p:nvSpPr>'
            f'<p:spPr>{xfrm}<a:solidFill><a:schemeClr val="accent1"/></a:solidFill><a:ln w="25400"/></p:spPr>'
            f'<p:txBody><a:bodyPr>{body}</a:bodyPr><a:p><a:r><a:rPr sz="2400"/><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>')


def frame(data):
    return ('<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="9" name="g"/><p:cNvGraphicFramePr/><p:nvPr/>'
            '</p:nvGraphicFramePr><p:xfrm><a:off x="457200" y="457200"/><a:ext cx="5486400" cy="3657600"/></p:xfrm>'
            f'{data}</p:graphicFrame>')


def slide(body, root="p:sld", extra="", after=""):
    tree = ('<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            f'<p:grpSpPr/>{body}</p:spTree></p:cSld>')
    return x(root, PNS, tree + after, extra)


def pptx():
    def deck(body, **parts):
        return {"ppt/slides/slide1.xml": slide(body), **parts}

    table = graphic("http://schemas.openxmlformats.org/drawingml/2006/table",
                    '<a:tbl><a:tblPr firstRow="1" bandRow="1"/><a:tblGrid><a:gridCol w="1828800"/>'
                    '<a:gridCol w="1828800"/></a:tblGrid>' + "".join(
                        f'<a:tr h="370840"><a:tc{m}><a:txBody><a:bodyPr/><a:p><a:r><a:t>c</a:t></a:r></a:p></a:txBody>'
                        '<a:tcPr/></a:tc><a:tc><a:txBody><a:bodyPr/><a:p/></a:txBody><a:tcPr/></a:tc></a:tr>'
                        for m in ['', ' gridSpan="2"', ' rowSpan="2"']) + "</a:tbl>")
    theme = x("a:theme", {"a": A},
              '<a:themeElements><a:clrScheme name="c">' + "".join(
                  f'<a:{n}><a:srgbClr val="{v}"/></a:{n}>' for n, v in [
                      ("dk1", "000000"), ("lt1", "FFFFFF"), ("dk2", "1F497D"), ("lt2", "EEECE1"),
                      ("accent1", "4F81BD"), ("accent2", "C0504D")]) +
              '</a:clrScheme><a:fontScheme name="f"><a:majorFont><a:latin typeface="Calibri"/></a:majorFont>'
              '<a:minorFont><a:latin typeface="Calibri"/></a:minorFont></a:fontScheme></a:themeElements>')
    pic = ('<p:pic><p:nvPicPr><p:cNvPr id="3" name="i"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill>'
           '<a:blip r:embed="r_image1"><a:grayscl/></a:blip><a:srcRect l="10000" t="10000"/></p:blipFill><p:spPr>'
           '<a:xfrm rot="2700000" flipH="1"><a:off x="0" y="0"/><a:ext cx="1828800" cy="1828800"/></a:xfrm>'
           '<a:prstGeom prst="ellipse"/></p:spPr></p:pic>')
    title = '<p:ph type="title"/>'
    ids = ('<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="r_slideLayout1"/></p:sldLayoutIdLst>'
           '<p:txStyles><p:titleStyle><a:lvl1pPr algn="ctr"><a:defRPr sz="4400"/></a:lvl1pPr></p:titleStyle>'
           '<p:bodyStyle><a:lvl1pPr marL="342900" indent="-342900"><a:buChar char="*"/></a:lvl1pPr></p:bodyStyle></p:txStyles>')
    return {
        "shapes": deck(shape(2, text="one", prst="cloud") + shape(3, x0=4572000, prst="rightArrow", body="<a:normAutofit/>")),
        "layouts": deck(shape(2, title, "Title") + shape(3, '<p:ph type="body" idx="1"/>', "bullet"), **{
            "ppt/slideLayouts/slideLayout1.xml": slide(shape(2, title, "layout"), "p:sldLayout"),
            "ppt/slideMasters/slideMaster1.xml": slide(shape(2, title, "master"), "p:sldMaster", after=ids),
            "ppt/theme/theme1.xml": theme}),
        "tables": deck(frame(table)),
        "chart": deck(frame(CHART_REF), **{"ppt/charts/chart1.xml": chart("pieChart", "")}),
        "smartart": deck(frame(DIAGRAM_REF), **smartart("ppt")),
        "emf": deck(pic, **{"ppt/media/image1.emf": emf()}),
        "picture": deck(pic, **{"ppt/media/image1.png": png()}),
        "notes": {"ppt/slides/slide1.xml": slide(shape(2)), "ppt/slides/slide2.xml": slide(shape(2, text="two")),
                  "ppt/notesSlides/notesSlide1.xml": slide(shape(2, text="note"), "p:notes")},
        "group": deck('<p:grpSp><p:nvGrpSpPr><p:cNvPr id="5" name="g"/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
                      '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="4000000" cy="3000000"/><a:chOff x="0" y="0"/>'
                      f'<a:chExt cx="8000000" cy="6000000"/></a:xfrm></p:grpSpPr>{shape(6)}</p:grpSp>'),
    }


# Small shapes of what is costly or deep, for the mutator to grow -------------

def hostile():
    doc = lambda body, **parts: {"word/document.xml": document(body), **parts}
    run = lambda inner: f"<w:p><w:r>{inner}</w:r></w:p>"
    head = f'<w:tr><w:trPr><w:tblHeader/></w:trPr>{cell("h") * 4}</w:tr>'
    nest = p()
    for _ in range(6):
        nest = f"<w:tbl><w:tr><w:tc>{nest}{p()}</w:tc></w:tr></w:tbl>"
    change = '<w:pPrChange w:id="1" w:author="a"><w:pPr/></w:pPrChange>'
    word = {
        "h-nested": doc(nest + p()),
        "h-fields": doc(run('<w:fldChar w:fldCharType="begin"/>') * 20 + p() * 20),
        "h-header-rows": doc(f"<w:tbl>{head * 20}</w:tbl>{p()}"),
        "h-deep": doc("<w:p>" + "".join(f'<w:x xmlns:n{i}="u">' for i in range(60)) + "</w:x>" * 60 + "</w:p>"),
        "h-ampersands": doc(p("& " * 200)),
        "h-changes": doc(f"<w:p><w:pPr>{change * 40}</w:pPr></w:p>"),
        "h-deleted": doc("<w:sdt><w:sdtContent>" * 8 + '<w:del w:id="1">' + p() + "</w:del>"
                         + "</w:sdtContent></w:sdt>" * 8),
    }

    def cells(body, styles="", **parts):
        if styles:
            parts["xl/styles.xml"] = x("styleSheet", {}, styles, f' xmlns="{S}"')
        return {"xl/worksheets/sheet1.xml": sheet(body), **parts}

    one = '<row r="1"><c r="A1" s="1"><v>1</v></c></row>'
    style = lambda fmt, size: (f'<numFmts><numFmt numFmtId="164" formatCode="{fmt}"/></numFmts>'
                               f'<fonts><font><sz val="{size}"/></font></fonts>'
                               '<cellXfs><xf/><xf numFmtId="164"><alignment wrapText="1"/></xf></cellXfs>')
    workbook = lambda body: x("workbook", {"r": R}, body, f' xmlns="{S}"')
    entry = lambda i: f'<sheet name="S{i}" sheetId="{i}" r:id="r_sheet1"/>'
    excel = {
        "h-shared": {**cells("".join(f'<row r="{r}"><c r="A{r}" t="s"><v>0</v></c></row>' for r in range(1, 30))),
                     "xl/sharedStrings.xml": x("sst", {}, f"<si><t>{'long ' * 400}</t></si>", f' xmlns="{S}"')},
        "h-same-sheet": cells(one, **{"xl/workbook.xml": workbook(
            "<sheets>" + "".join(entry(i) for i in range(1, 30)) + "</sheets>")}),
        "h-names": {**cells('<row r="1"><c r="A1"><f>n</f></c></row>'), "xl/workbook.xml": workbook(
            f'<sheets>{entry(1)}</sheets><definedNames><definedName name="n">m+n</definedName>'
            '<definedName name="m">n</definedName></definedNames>')},
        "h-fill-format": cells(one, style("*-0", "0.001")),
        "h-long-format": cells(one, style("0" * 2000 + "&quot;" + "x" * 500 + "&quot;", "11")),
        "h-tiny-wrap": cells(f'<row r="1"><c r="A1" t="inlineStr" s="1"><is><t>{"w " * 800}</t></is></c></row>',
                             style("General", "0.01")),
        "h-ranges": {"xl/worksheets/sheet1.xml": sheet(rows(), (
            f'<conditionalFormatting sqref="{"A1:D8 " * 100}">' + "".join(
                f'<cfRule type="containsText" priority="{i}" operator="containsText" text="*a*a*a*b"/>'
                for i in range(20)) + "</conditionalFormatting>"))},
        "h-merges": cells(rows(), **{}),
    }
    excel["h-merges"] = {"xl/worksheets/sheet1.xml": sheet(rows(), "<mergeCells>" + "".join(
        f'<mergeCell ref="F{i}:G{i}"/>' for i in range(1, 100)) + "</mergeCells><cols>"
        + '<col min="1" max="16384"/>' * 50 + "</cols>")}

    deck = lambda body, **parts: {"ppt/slides/slide1.xml": slide(body), **parts}
    text = lambda t: deck(shape(2, text=t))
    fill = lambda inner: deck(shape(2).replace('<a:solidFill><a:schemeClr val="accent1"/></a:solidFill>', inner))
    image = {"ppt/media/image1.png": png()}
    blip = lambda inner, after: f'<a:blipFill><a:blip r:embed="r_image1">{inner}</a:blip>{after}</a:blipFill>'
    slides = {
        "h-smartart-again": deck(frame(DIAGRAM_REF) * 12, **smartart("ppt")),
        "h-tiles": {**fill(blip("", '<a:tile sx="1" sy="1"/>')), **image},
        "h-effects": {**fill(blip("<a:grayscl/>" * 200, "<a:stretch/>")), **image},
        "h-bad-picture": {**deck(shape(2)), **{"ppt/slides/slide1.xml": slide(
            '<p:pic><p:blipFill><a:blip r:embed="r_image1"/></p:blipFill><p:spPr/></p:pic>' * 12)},
            "ppt/media/image1.png": png()[:40]},
        "h-stops": fill("<a:gradFill><a:gsLst>" + '<a:gs pos="0"><a:srgbClr val="FF0000"><a:tint val="1"/>'
                        "</a:srgbClr></a:gs>" * 200 + "</a:gsLst></a:gradFill>"),
        "h-rtl": text("</a:t></a:r>" + "<a:r><a:t>\u05d0 a </a:t></a:r>" * 80 + "<a:r><a:t>"),
        "h-hyphens": text("a-" * 800),
        "h-numbers": text("</a:t></a:r>" + '<a:fld id="1" type="slidenum"><a:t>1</a:t></a:fld>' * 80 + "<a:r><a:t>"),
        "h-chart-label": deck(frame(CHART_REF), **{"ppt/charts/chart1.xml": chart().replace(
            b"<c:v>a</c:v>", b"<c:v>" + b"a\n" * 300 + b"</c:v>").replace(
            b"<c:numLit>", b"<c:numLit><c:formatCode>" + b"0" * 2000 + b"</c:formatCode>")}),
    }
    return {"docx": word, "xlsx": excel, "pptx": slides}


def main(out):
    out = pathlib.Path(out)
    raw = out / "office_package"
    raw.mkdir(parents=True, exist_ok=True)
    mains = {"docx": "word/document.xml", "xlsx": "xl/workbook.xml", "pptx": "ppt/presentation.xml"}
    for number, (kind, make) in enumerate((("docx", docx), ("xlsx", xlsx), ("pptx", pptx))):
        folder = out / f"office_{kind}"
        folder.mkdir(parents=True, exist_ok=True)
        for name, parts in {**make(), **hostile()[kind]}.items():
            (folder / name).write_bytes(b"\n".join(
                b"@@@ " + part.encode() + b"\n" + data for part, data in parts.items()))
            packed = io.BytesIO()
            with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("_rels/.rels", f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
                           f'relationships"><Relationship Id="r" Type="{R}/officeDocument" Target="{mains[kind]}"/>'
                           '</Relationships>')
                for part, data in parts.items():
                    z.writestr(part, data)
            (raw / f"{kind}-{name}").write_bytes(bytes([number]) + packed.getvalue())


if __name__ == "__main__":
    main(sys.argv[1])

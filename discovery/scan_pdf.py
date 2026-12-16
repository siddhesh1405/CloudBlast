"""Paginated PDF layout for archived CloudBlast scans using standard PDF fonts."""
import json
import textwrap


def _text(x, y, value, size=10, font='F1', color='0.16 0.23 0.34'):
    value = str(value).replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')
    return f'BT /{font} {size} Tf {color} rg 1 0 0 1 {x} {y} Tm ({value}) Tj ET'


class Layout:
    def __init__(self):
        self.pages = []
        self.new_page()

    def new_page(self):
        self.page = [
            '0.10 0.17 0.29 rg 0 767 595 75 re f',
            _text(44, 804, 'CloudBlast', 22, 'F2', '1 1 1'),
            _text(44, 782, 'AWS environment scan report', 11, 'F1', '0.79 0.87 0.96'),
        ]
        self.pages.append(self.page)
        self.y = 737

    def reserve(self, height):
        if self.y - height < 55:
            self.new_page()

    def heading(self, label):
        self.reserve(65)
        self.page.append(f'0.92 0.95 0.98 rg 44 {self.y - 7} 507 23 re f')
        self.page.append(_text(53, self.y, label, 12, 'F2'))
        self.y -= 32

    def paragraph(self, value, *, bold=False, mono=False, leading=15):
        for line in textwrap.wrap(str(value), width=80 if mono else 82) or ['']:
            self.reserve(leading)
            self.page.append(_text(47, self.y, line, 10, 'F3' if mono else 'F2' if bold else 'F1'))
            self.y -= leading

    def gap(self):
        self.y -= 9


def _is_simulator_bucket(resource_type, resource_id):
    return resource_type in ('S3Bucket', 'AWS::S3::Bucket') and str(resource_id or '').startswith(
        'cloudblast-self-heal-sim-')


def _latest_signals(signals):
    latest = {}
    for signal in signals:
        key = tuple(signal.get(field) for field in ('resource_type', 'resource_id', 'metric', 'filter_id'))
        if _is_simulator_bucket(*key[:2]):
            continue
        if key not in latest or (signal.get('timestamp') or '') >= (latest[key].get('timestamp') or ''):
            latest[key] = signal
    return latest.values()


def _append_rows(layout, title, columns, rows, empty):
    def header(label):
        layout.heading(label)
        layout.page.append(f'0.95 0.96 0.98 rg 44 {layout.y - 6} 507 17 re f')
        x = 44
        for name, width in columns:
            layout.page.append(_text(x + 5, layout.y, name, 9, 'F2'))
            x += width
        layout.y -= 16

    if not rows:
        layout.heading(title)
        layout.paragraph(empty)
        layout.gap()
        return

    layout.reserve(75)
    header(title)
    for index, row in enumerate(rows):
        cells = [textwrap.wrap(str(value or '—'), width=int((width - 10) / 4.8),
                               break_on_hyphens=False)
                 for value, (_, width) in zip(row, columns)]
        line_count = max(map(len, cells))
        offset = 0
        while offset < line_count:
            remaining = line_count - offset
            capacity = (layout.y - 61) // 10
            if remaining > capacity:
                layout.new_page()
                header(f'{title} (continued)')
                capacity = (layout.y - 61) // 10
            lines = min(remaining, capacity)
            height = lines * 10 + 6
            bottom = layout.y - height + 6
            if index % 2:
                layout.page.append(f'0.97 0.98 0.99 rg 44 {bottom} 507 {height} re f')
            layout.page.append(f'0.88 0.91 0.94 RG 44 {bottom} m 551 {bottom} l S')
            x = 44
            for cell, (_, width) in zip(cells, columns):
                for line_index, line in enumerate(cell[offset:offset + lines]):
                    layout.page.append(_text(x + 5, layout.y - line_index * 10, line, 8, 'F3'))
                x += width
            layout.y -= height
            offset += lines
    layout.gap()


def _metric_row(signal):
    value = signal.get('value')
    if value is None:
        value = signal.get('average')
    unit = signal.get('unit') or ''
    if value is None:
        reading = 'No reading'
    elif unit == 'Percent' and isinstance(value, (int, float)):
        reading = f'{value:.2f}%'
    else:
        reading = f'{value} {unit}'.strip()
    metric = signal.get('metric') or 'Unknown metric'
    if signal.get('filter_id'):
        metric += f" ({signal['filter_id']})"
    return (f"{signal.get('resource_type', '')} {signal.get('resource_id', '')}",
            metric, reading, signal.get('status') or 'unknown', signal.get('timestamp'))


def build_scan_pdf(report):
    layout = Layout()
    layout.heading('Scan summary')
    layout.paragraph(f"Generated (UTC): {report.get('generated_at', 'Unknown')}")
    layout.paragraph(f"Collection status: {report.get('collection_status', 'unknown').capitalize()}")
    layout.gap()
    for region in report.get('regions', []):
        inv = region.get('inventory') or {}
        graph = region.get('dependency_map') or {}
        resources = [r for r in graph.get('resources', []) if not (
            r.get('type') == 'S3Bucket' and str(r.get('id', '')).startswith('cloudblast-self-heal-sim-'))]
        findings = [f for f in (region.get('detection') or {}).get('findings', []) if not (
            f.get('resource_type') == 'S3Bucket' and str(f.get('resource_id', '')).startswith('cloudblast-self-heal-sim-'))]
        impacts = {a.get('finding_id'): a for a in
                   (region.get('impact_analysis') or {}).get('finding_assessments', [])}
        monitoring = region.get('monitoring') or {}
        alerts = region.get('alerts', [])
        layout.heading(f"Region  /  {inv.get('region', 'unknown')}")
        layout.paragraph(f"Account: {inv.get('account_id') or 'Unavailable'}")
        layout.paragraph(f"{len(resources)} resources  |  {len(findings)} findings  |  {len(alerts)} monitoring alerts", bold=True)
        layout.gap()
        layout.heading('Findings and possible impact')
        if not findings:
            layout.paragraph('No findings recorded in this scan.')
        for finding in findings:
            layout.reserve(90)
            layout.paragraph(f"Action needed  |  {finding.get('code', 'Finding')}", bold=True)
            layout.paragraph(finding.get('title') or finding.get('message') or '')
            layout.paragraph(f"{finding.get('resource_type', '')}  {finding.get('resource_id', '')}", mono=True)
            evidence = finding.get('evidence')
            if isinstance(evidence, dict) and evidence:
                layout.paragraph('Evidence', bold=True)
                for key, value in evidence.items():
                    label = key.replace('_', ' ').capitalize()
                    layout.paragraph(f"{label}: {value if isinstance(value, str) else json.dumps(value, default=str)}")
            elif evidence is not None:
                layout.paragraph(f'Evidence: {evidence}')
            assessment = impacts.get(finding.get('finding_id'), {})
            candidates = assessment.get('potentially_affected_resources') or []
            if candidates:
                layout.paragraph('Connected resources to review', bold=True)
                for item in candidates:
                    layout.paragraph(f"{item.get('resource_type', '')}  {item.get('resource_id', '')}", mono=True)
                layout.paragraph('Graph connections indicate potential impact.')
            layout.gap()
        layout.heading('Monitoring')
        layout.paragraph(f"{len(monitoring.get('signals', []))} collected signals  |  {len(alerts)} alerts")
        for alert in alerts:
            layout.paragraph(f"{alert.get('code', '')}  |  {alert.get('resource_type', '')}  {alert.get('resource_id', '')}")
        errors = (inv.get('collection_errors') or []) + (monitoring.get('collection_errors') or [])
        if errors:
            layout.heading('Regional collection errors')
            for error in errors:
                layout.paragraph(f"{error.get('operation', 'Issue')}: {error.get('reason') or error.get('message') or 'Unavailable'}")
        layout.new_page()
        layout.heading(f"Resource inventory  /  {inv.get('region', 'unknown')}")
        row_leading = 13
        for resource in sorted(resources, key=lambda r: (r.get('type') or '', r.get('id') or '')):
            row = f"{resource.get('type', 'Resource')}  |  {resource.get('id', 'unknown')}"
            name = resource.get('name')
            identifier = str(resource.get('id', ''))
            if name and name not in (identifier, identifier.rsplit('/', 1)[-1]):
                row += f"  |  {name}"
            height = row_leading * len(textwrap.wrap(row, width=80))
            if layout.y - height < 55:
                layout.new_page()
                layout.heading('Resource inventory (continued)')
            layout.paragraph(row, mono=True, leading=row_leading)
        if not resources:
            layout.paragraph('No resources recorded in this scan.')
        layout.new_page()
        edges = graph.get('dependencies') or []
        relationship_rows = []
        for edge in edges:
            if (_is_simulator_bucket(edge.get('source_type'), edge.get('source')) or
                    _is_simulator_bucket(edge.get('target_type'), edge.get('target'))):
                continue
            relation = (edge.get('relationship') or 'connection').replace('_', ' ')
            relationship_rows.append(
                (f"{edge.get('source_type', '')} {edge.get('source', '')}", relation,
                f"{edge.get('target_type', '')} {edge.get('target', '')}"))
        _append_rows(layout, 'Dependency relationships',
                     [('From', 213), ('Relationship', 81), ('To', 213)], relationship_rows,
                     'No relationships recorded in this scan.')
        _append_rows(layout, 'Monitoring readings',
                     [('Resource', 140), ('Metric', 112), ('Value', 82), ('Status', 62), ('Time', 111)],
                     [_metric_row(signal) for signal in _latest_signals(monitoring.get('signals') or [])],
                     'No monitoring signals recorded in this scan.')
        audit = inv.get('audit_evidence') or {}
        audit_rows = []
        for event in audit.get('cloudtrail_events') or []:
            if event.get('ReadOnly') not in (False, 'false') or event.get('Succeeded') is not True:
                continue
            resources = event.get('Resources') or []
            if any(_is_simulator_bucket(r.get('ResourceType'), r.get('ResourceName')) for r in resources):
                continue
            names = ', '.join(r['ResourceName'] for r in resources if r.get('ResourceName'))
            audit_rows.append((event.get('EventTime'), event.get('EventName'), names))
        config_rows = [
            (f"{item.get('resource_type', '')} {item.get('resource_id', '')}",
             item.get('status'), item.get('capture_time'))
            for item in audit.get('config_latest_items') or []
            if not _is_simulator_bucket(item.get('resource_type'), item.get('resource_id'))
        ]
        if config_rows:
            _append_rows(layout, 'AWS Config history',
                         [('Resource', 295), ('Status', 97), ('Time', 115)], config_rows, '')
        if audit_rows:
            _append_rows(layout, 'Successful CloudTrail writes',
                         [('Time', 115), ('Event', 142), ('Resources', 250)], audit_rows, '')
        layout.gap()
    if report.get('collection_errors'):
        layout.heading('Global collection errors')
        for error in report['collection_errors']:
            layout.paragraph(str(error))
    return _encode_pdf(layout.pages)


def _encode_pdf(pages):
    page_refs = ' '.join(f'{6 + i * 2} 0 R' for i in range(len(pages)))
    objects = ['<< /Type /Catalog /Pages 2 0 R >>',
               f'<< /Type /Pages /Kids [{page_refs}] /Count {len(pages)} >>']
    for font in ('Helvetica', 'Helvetica-Bold', 'Courier'):
        objects.append(f'<< /Type /Font /Subtype /Type1 /BaseFont /{font} /Encoding /WinAnsiEncoding >>')
    for index, commands in enumerate(pages):
        content_id = 7 + index * 2
        footer = ['0.82 0.86 0.91 RG 44 43 m 551 43 l S',
                  _text(44, 27, 'CloudBlast  /  AWS scan evidence', 9),
                  _text(475, 27, f'Page {index + 1} of {len(pages)}', 9)]
        stream = '\n'.join(commands + footer).encode('cp1252', 'replace')
        objects.extend([
            f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_id} 0 R >>',
            f'<< /Length {len(stream)} >>\nstream\n{stream.decode("cp1252")}\nendstream',
        ])
    output = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f'{number} 0 obj\n{body}\nendobj\n'.encode('cp1252', 'replace'))
    xref = len(output)
    output.extend(f'xref\n0 {len(objects) + 1}\n0000000000 65535 f \n'.encode())
    for offset in offsets:
        output.extend(f'{offset:010d} 00000 n \n'.encode())
    output.extend(f'trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF'.encode())
    return bytes(output)

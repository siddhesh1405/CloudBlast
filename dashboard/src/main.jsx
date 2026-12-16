import React, {useCallback, useEffect, useRef, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './styles.css';

const EMPTY_STATUS = {mode:'unknown', status:'loading', message:'Connecting to CloudBlast…'};
const NAV_ITEMS = [
  {id:'overview',label:'Overview'},
  {id:'relationships',label:'Relationships'},
  {id:'findings',label:'Findings'},
  {id:'monitoring',label:'Monitoring'},
  {id:'reports',label:'Reports'},
];

function App() {
  const [data, setData] = useState(null);
  const [reports, setReports] = useState([]);
  const [scanStatus, setScanStatus] = useState(EMPTY_STATUS);
  const [loadError, setLoadError] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [scanStarting, setScanStarting] = useState(false);
  const [activeView, setActiveView] = useState('overview');
  const refreshRequestId = useRef(0);

  const refresh = useCallback(async () => {
    const requestId = ++refreshRequestId.current;
    setRefreshing(true);
    try {
      const [reportResponse, statusResponse, reportListResponse] = await Promise.all([
        fetch('/api/live', {cache:'no-store'}),
        fetch('/api/status', {cache:'no-store'}),
        fetch('/api/reports', {cache:'no-store'}),
      ]);
      const [status, reportList, report] = await Promise.all([
        statusResponse.json(),
        reportListResponse.ok ? reportListResponse.json() : Promise.resolve({reports:[]}),
        reportResponse.json(),
      ]);
      if (requestId !== refreshRequestId.current) return;
      setScanStatus(status);
      setReports(reportList.reports || []);
      if (reportResponse.ok) {
        setData(current => {
          const currentGenerated = Date.parse(current?.generated_at || '') || 0;
          const incomingGenerated = Date.parse(report.generated_at || '') || 0;
          return currentGenerated > incomingGenerated ? current : report;
        });
      } else if (status.status !== 'scanning' || reportResponse.status !== 404) {
        throw new Error(report.message || 'No saved scan report is available.');
      }
      setLoadError('');
    } catch (error) {
      if (requestId === refreshRequestId.current) setLoadError(error.message || 'CloudBlast API is unavailable.');
    } finally {
      if (requestId === refreshRequestId.current) setRefreshing(false);
    }
  }, []);

  const startScan = useCallback(async () => {
    setScanStarting(true);
    try {
      const response = await fetch('/api/scan', {method:'POST', cache:'no-store'});
      const result = await response.json();
      if (!response.ok) throw new Error(result.message || 'Could not start a scan.');
      setScanStatus(current => ({...current, status:'scanning', message:result.message}));
      const pollForCompletion = async () => {
        await refresh();
        const statusResponse = await fetch('/api/status', {cache:'no-store'});
        const status = await statusResponse.json();
        if (status.status === 'scanning') window.setTimeout(pollForCompletion, 1500);
      };
      window.setTimeout(pollForCompletion, 1500);
    } catch (error) {
      setLoadError(error.message || 'Could not start a scan.');
    } finally {
      setScanStarting(false);
    }
  }, [refresh]);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [refresh]);

  const regions = data?.regions || [];
  const resourceTotal = regions.reduce((count, region) => count + visibleResources(region).length, 0);
  const findingTotal = regions.reduce((count, region) => count + visibleFindings(region).length, 0);
  const errorTotal = (data?.collection_errors || []).length + regions.reduce((count, region) =>
    count + (region.inventory?.collection_errors?.length || 0) + (region.monitoring?.collection_errors?.length || 0), 0);
  const liveMode = scanStatus.mode === 'periodic_read_only_scan';

  return <main className="app-shell">
    <header className="topbar">
      <div className="brand"><div><h1>CloudBlast</h1><p>Cloud environment monitor</p></div></div>
      <div className="top-actions">
        {liveMode && <button className="primary-button" onClick={startScan} disabled={scanStarting || scanStatus.status==='scanning'}>Refresh</button>}
      </div>
    </header>

    <section className="intro-row">
      <div><p className="eyebrow">AWS ENVIRONMENT</p><h2>{NAV_ITEMS.find(item=>item.id===activeView)?.label || 'Overview'}</h2>
        <p className="subtle">Live inventory, findings, and monitoring for selected regions.</p></div>
      <div className={`scan-state ${scanStatus.status === 'complete' ? 'good' : scanStatus.status === 'scanning' ? 'working' : 'neutral'}`}>
        <span className="scan-dot"/><div><strong>{scanStatus.status === 'scanning' ? 'Scanning AWS' : scanStatus.status === 'complete' ? 'Up to date' : scanStatus.status || 'unknown'}</strong><small>{scanStatus.message || 'Scan status unavailable'}</small></div>
      </div>
    </section>

    {loadError && <div className="notice error-notice"><strong>Report unavailable</strong><span>{loadError}</span><small>Check that dashboard_server.py is running and that a scan report exists.</small></div>}
    {!data && !loadError && (scanStatus.status === 'loading' || scanStatus.status === 'scanning' || refreshing) &&
      <div className="notice" role="status">
        <strong>Loading scan data…</strong>
        <span>{scanStatus.status === 'scanning' ? 'The dashboard will show results when the scan finishes.' : 'Checking for the latest saved scan.'}</span>
      </div>}
    {data && scanStatus.status === 'scanning' &&
      <div className="notice" role="status">Showing the last saved scan while AWS data is updated.</div>}
    {data && <>
      <div className="dashboard-layout">
        <nav className="sidebar-nav" aria-label="Dashboard sections">{NAV_ITEMS.map(item=><button key={item.id} className={activeView===item.id?'active':''} onClick={()=>setActiveView(item.id)}>{item.label}</button>)}</nav>
        <div className="dashboard-view">
          {activeView==='overview' && <>
            <div className={`summary-grid${errorTotal > 0 ? " with-errors" : ""}`}>
              <SummaryCard label="Scanned regions" value={regions.length} tone={data.collection_status==='complete'?'green':'amber'}/>
              <SummaryCard label="Discovered resources" value={resourceTotal}/>
              <SummaryCard label="Open findings" value={findingTotal} tone={findingTotal?'amber':'green'}/>
              {errorTotal > 0 && <SummaryCard label="Collection errors" value={errorTotal} tone="red"/>}
            </div>
            <CoveragePanel coverage={data.scope_coverage}/>
            <div className="meta-strip"><span><b>Updated</b> {formatDate(scanStatus.last_completed_at || data.generated_at)}</span></div>
            {(data.collection_errors || []).length > 0 && <ErrorPanel title="Region scan errors" errors={data.collection_errors}/>}
          </>}
          {activeView==='reports' ? <Reports reports={reports}/> : <>
            {regions.length === 0 && <div className="empty-panel">No region scan completed. Review AWS credentials, region selection, and read permissions.</div>}
            {regions.map((region, index) => <Region key={region.inventory?.region || index} report={region} activeView={activeView}/>)}
          </>}
        </div>
      </div>
    </>}
  </main>;
}

function isSimulatorBucket(type, id) {
  return ['S3Bucket', 'AWS::S3::Bucket'].includes(type) &&
    typeof id === 'string' && id.startsWith('cloudblast-self-heal-sim-');
}

function visibleResources(region) {
  return (region.dependency_map?.resources || []).filter(resource =>
    !isSimulatorBucket(resource.type, resource.id)
  );
}

function visibleSignals(region) {
  return (region.monitoring?.signals || []).filter(signal =>
    !isSimulatorBucket(signal.resource_type, signal.resource_id)
  );
}

function involvesSimulatorBucket(edge) {
  return isSimulatorBucket(edge.source_type, edge.source) ||
    isSimulatorBucket(edge.target_type, edge.target);
}

function visibleRelationships(region) {
  return (region.dependency_map?.dependencies || []).filter(edge => !involvesSimulatorBucket(edge));
}

function visibleFindings(region) {
  return (region.detection?.findings || []).filter(finding =>
    !isSimulatorBucket(finding.resource_type, finding.resource_id)
  );
}

function Region({report,activeView}) {
  const inventory = report.inventory || {};
  const resources = visibleResources(report);
  const edges = visibleRelationships(report);
  const resourcesById = new Map(resources.map(resource => [resource.id, resource]));
  const findings = visibleFindings(report);
  const signals = visibleSignals(report);
  const latestSignals = Object.values(signals.reduce((latest, signal) => {
    const key = `${signal.resource_type}:${signal.resource_id}:${signal.metric}:${signal.filter_id || ''}`;
    const currentTime = signal.timestamp ? new Date(signal.timestamp).valueOf() : -1;
    const savedTime = latest[key]?.timestamp ? new Date(latest[key].timestamp).valueOf() : -1;
    if (!latest[key] || currentTime >= savedTime) latest[key] = signal;
    return latest;
  }, {}));
  const alerts = (report.alerts || []).filter(alert =>
    !isSimulatorBucket(alert.resource_type, alert.resource_id)
  );
  const graphWarnings = (report.impact_analysis?.graph_validation?.warnings || []).filter(shouldDisplayGraphWarning);
  const audit = inventory.audit_evidence || {};
  const configItems = (audit.config_latest_items || []).filter(item =>
    !isSimulatorBucket(item.resource_type, item.resource_id)
  );
  const cloudTrailEvents = (audit.cloudtrail_events || []).filter(event =>
    (event.ReadOnly === false || event.ReadOnly === 'false') &&
    event.Succeeded === true &&
    !(event.Resources || []).some(resource =>
      isSimulatorBucket(resource.ResourceType, resource.ResourceName)
    )
  );
  const [query, setQuery] = useState('');
  const [resourceType, setResourceType] = useState('all');
  const counts = resources.reduce((result, resource) => {
    result[resource.type] = (result[resource.type] || 0) + 1;
    return result;
  }, {});
  const types = Object.keys(counts).sort();
  const filteredResources = resources.filter(resource => {
    const matchesType = resourceType === 'all' || resource.type === resourceType;
    const matchesQuery = `${resource.type} ${resource.id} ${resource.name || ''}`.toLowerCase().includes(query.toLowerCase());
    return matchesType && matchesQuery;
  }).sort((a,b) => a.type.localeCompare(b.type) || a.id.localeCompare(b.id));

  return <article className="region-panel">
    <div className="region-heading"><div><p className="eyebrow">AWS REGION</p><h2>{inventory.region || 'Unknown region'}</h2></div>
      {inventory.collection_status !== 'complete' && <span className={`status-pill ${inventory.collection_status || 'unknown'}`}>{inventory.collection_status || 'unknown'} inventory</span>}</div>
    {activeView==='overview' && <><div className="identity-line"><span>Account <b>{inventory.account_id || 'unavailable'}</b></span><span>Caller <b>{inventory.caller_arn || 'unavailable'}</b></span></div>
      <div className="type-chips">{types.map(type => <span key={type} className="type-chip">{formatResourceType(type)}<b>{counts[type]}</b></span>)}</div>
      {inventory.collection_errors?.length > 0 && <ErrorPanel title="Partial inventory errors" errors={inventory.collection_errors}/>}</>}

    {activeView==='overview' && <section className="content-section">
      <div className="section-heading"><div><h3>Discovered resources</h3></div></div>
      <div className="table-tools"><input aria-label="Search resources" placeholder="Search by type, ID, or name" value={query} onChange={event => setQuery(event.target.value)}/>
        <select aria-label="Filter resource type" value={resourceType} onChange={event => setResourceType(event.target.value)}><option value="all">All resource types</option>{types.map(type => <option key={type} value={type}>{formatResourceType(type)}</option>)}</select></div>
      <ResourceTable resources={filteredResources}/>
    </section>}

    {activeView==='relationships' && <RelationshipTable edges={edges}/>}

    {activeView==='findings' && <section className="content-section">
      <div className="section-heading"><div><h3>Findings and possible impact</h3></div><span className="count-label">{findings.length} findings</span></div>
      {findings.length ? <div className="finding-list">{findings.map(finding => <FindingCard key={finding.finding_id} finding={finding} edges={edges} resourcesById={resourcesById}/>)}</div>
        : <div className={`empty-panel ${inventory.collection_status==='complete'?'success-empty':''}`}>{inventory.collection_status==='complete'?'No configuration findings in the successfully collected configuration.':'Findings cannot be concluded because inventory collection is incomplete.'}</div>}
      {graphWarnings.length > 0 && <ErrorPanel title="Graph evidence warnings" errors={graphWarnings}/>}
    </section>}

    {activeView==='monitoring' && <section className="content-section">
      <div className="section-heading"><div><h3>Monitoring and alerts</h3></div><span className="count-label">{latestSignals.length} metrics · {alerts.length} alerts</span></div>
      {alerts.length > 0 && <Rows rows={alerts.map(alert => ({alert:`${alert.severity || ''} ${alert.code || ''}`.trim(),resource:resourceReference(alert.resource_type,alert.resource_id),evidence:alert.evidence}))} fields={['alert','resource','evidence']} labels={{alert:'Alert',resource:'Resource',evidence:'Evidence'}}/>}
      <Rows rows={latestSignals.map(signal => ({resource:resourceReference(signal.resource_type,signal.resource_id),metric:signal.metric,status:signal.status,value:measurementValue(signal.value ?? signal.average,signal.unit),timestamp:signal.timestamp}))} fields={['resource','metric','status','value','timestamp']} labels={{resource:'Resource',metric:'Metric',status:'Status',value:'Value',timestamp:'Time'}}/>
      {(report.monitoring?.collection_errors || []).length > 0 && <details className="secondary-details"><summary>Collection errors</summary>
        <ErrorPanel title="Monitoring collection errors" errors={report.monitoring.collection_errors}/>
      </details>}
    </section>}

    {activeView==='monitoring' && (configItems.length > 0 || cloudTrailEvents.length > 0) && <details className="secondary-details">
      <summary>{configItems.length > 0 ? 'Configuration history and recent changes' : 'Successful CloudTrail writes'}</summary>
      {configItems.length > 0 && <Rows rows={configItems.map(item=>({resource:resourceReference(item.resource_type,item.resource_id),status:item.status,time:item.capture_time}))} fields={['resource','status','time']} labels={{resource:'Resource',status:'Status',time:'Time'}}/>}
      {cloudTrailEvents.length > 0 && <CloudTrailEvents events={cloudTrailEvents}/>}
    </details>}

  </article>;
}

function CloudTrailEvents({events}) {
  const rows = events.map(event => ({
    event: event.EventName,
    resources: (event.Resources || []).map(item => item.ResourceName).filter(Boolean).join(', '),
    time: event.EventTime,
  }));
  const showResources = rows.some(row => row.resources);
  return <Rows
    rows={rows}
    fields={showResources ? ['event', 'resources', 'time'] : ['event', 'time']}
    labels={{event: 'Event', resources: 'Resources', time: 'Time'}}
  />;
}

function FindingCard({finding, edges, resourcesById}) {
  const connections = edges.filter(edge =>
    (edge.source === finding.resource_id && edge.source_type === finding.resource_type) ||
    (edge.target === finding.resource_id && edge.target_type === finding.resource_type)
  );
  const connectionLabels = [...new Set(connections.map(edge => formatConnection(edge, resourcesById)))];
  return <article className="finding-card">
    <div className="finding-top"><div><span className="severity medium">Action needed</span><span className="finding-code">{finding.code}</span></div></div>
    <h4>{finding.title || finding.message || finding.code}</h4>
    <div className="resource-ref">
      <strong>Affected resource</strong>
      <span>{shortResourceReference(finding.resource_type, finding.resource_id, resourcesById)}</span>
    </div>
    {finding.description && <p>{finding.description}</p>}
    <div className="evidence-box"><b>Finding evidence</b><span>{formatEvidence(finding.evidence)}</span></div>
    {finding.retention_note && <small className="retention-note">{finding.retention_note}</small>}
    {connectionLabels.length > 0 && <div className="impact-box">
      <div className="impact-heading"><b>Connected resources</b></div>
      <ul>{connectionLabels.map(label => <li key={label}>{label}</li>)}</ul>
    </div>}
  </article>;
}

function Reports({reports}) {
  const [selectedDate, setSelectedDate] = useState('');
  const matchingReports = selectedDate
    ? reports.filter(report => localDateKey(report.generated_at) === selectedDate)
    : reports;
  const rows = matchingReports.map(report => ({time:formatDate(report.generated_at),status:report.collection_status,
    regions:report.regions,findings:report.findings,download:<a className="download-link" href={report.download_url}>Download PDF</a>}));
  return <section className="region-panel history-panel">
    <div className="section-heading"><div><h3>Saved scan reports</h3><p>Each completed scan is archived here and can be downloaded as a PDF.</p></div><span className="count-label">{selectedDate ? `${rows.length} of ${reports.length} reports` : `${reports.length} reports`}</span></div>
    <div className="table-tools">
      <input type="date" aria-label="Filter reports by date" value={selectedDate}
        onChange={event => setSelectedDate(event.target.value)}/>
      {selectedDate && <button type="button" className="secondary-button"
        onClick={() => setSelectedDate('')}>Clear date</button>}
    </div>
    {rows.length ? <Rows rows={rows} fields={['time','status','regions','findings','download']}
      labels={{time:'Generated',status:'Scan status',regions:'Regions',findings:'Findings',download:'PDF'}}/>
      : <div className="empty-panel">{selectedDate ? 'No reports for this date.' : 'No scan reports have been archived yet.'}</div>}
  </section>;
}

function localDateKey(timestamp) {
  if (!timestamp) return '';
  const date = new Date(timestamp);
  if (Number.isNaN(date.valueOf())) return '';
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${date.getFullYear()}-${month}-${day}`;
}

function ResourceTable({resources}) {
  return <Rows rows={resources.map(resource => ({type:resource.type,'resource ID':resource.id,values:Object.fromEntries(Object.entries(resource).filter(([key])=>!['type','id'].includes(key)))}))} fields={['type','resource ID','values']} labels={{type:'Resource type','resource ID':'Resource ID',values:'AWS values'}}/>;
}

function RelationshipTable({edges}) {
  const [query, setQuery] = useState('');
  const search = query.trim().toLowerCase();
  const rows = edges.map(edge => ({
    from: resourceReference(edge.source_type, edge.source),
    relationship: formatHeader(edge.relationship),
    to: resourceReference(edge.target_type, edge.target),
  })).filter(row => Object.values(row).some(value => value.toLowerCase().includes(search)));

  return <section className="content-section">
    <div className="section-heading">
      <h3>Dependency relationships</h3>
      <span className="count-label" aria-live="polite">
        {search ? `${rows.length} of ${edges.length} connections` : `${edges.length} connections`}
      </span>
    </div>
    <div className="table-tools">
      <input type="search" aria-label="Search relationships"
        placeholder="Search by resource ID, type, or relationship"
        value={query} onChange={event => setQuery(event.target.value)}/>
    </div>
    {search && !rows.length
      ? <div className="empty-table">No matching relationships.</div>
      : <Rows rows={rows} fields={['from','relationship','to']}
          labels={{from:'From',relationship:'Relationship',to:'To'}}/>}
  </section>;
}

function SummaryCard({label,value,tone=''}) { return <article className={`summary-card ${tone}`}><span>{label}</span><strong>{value}</strong></article>; }
function CoveragePanel({coverage={}}) {
  const labels = {
    core_inventory:'VPC, EC2, security groups, S3',
    service_extensions:'EBS, Lambda, load balancers, S3 event links',
    iam_instance_profiles:'IAM instance profile links',
    iam_inventory:'IAM inventory',
    audit_evidence:'AWS Config and CloudTrail evidence',
    cloudwatch_metrics:'CloudWatch metrics',
    s3_request_metrics:'S3 request metrics',
  };
  const rows = Object.entries(labels).map(([key,label])=>({label,...(coverage[key]||{status:'unavailable'})}));
  const statusText = status => status==='not_requested'?'Not requested':'Incomplete';
  return <section className="coverage-panel" aria-label="Scan coverage">
    <div className="coverage-heading"><strong>Scan coverage</strong></div>
    <div className="coverage-grid">{rows.map(row=><div className="coverage-item" key={row.label}>
      <span>{row.label}</span>{row.status !== 'complete' && <b className={`coverage-status ${row.status}`}>{statusText(row.status)}</b>}
    </div>)}</div>
  </section>;
}
function ErrorPanel({title,errors}) {
  if (!errors?.length) return null;
  return <div className="error-panel"><strong>{title}</strong><ul>{errors.map((error,index)=><li key={index}>{error.operation || error.code || error.resource_type || 'Issue'}: {error.reason || error.message || error.code || JSON.stringify(error)}</li>)}</ul></div>;
}
function Rows({rows,fields,labels={}}) {
  if (!rows?.length) return <div className="empty-table">No records.</div>;
  return <div className="table-scroll"><table><thead><tr>{fields.map(field=><th key={field}>{labels[field] || formatHeader(field)}</th>)}</tr></thead><tbody>{rows.map((row,index)=><tr key={index}>{fields.map(field=><td key={field}>{formatCellValue(row[field])}</td>)}</tr>)}</tbody></table></div>;
}
function formatCellValue(value) { if (value == null || value === '') return '—'; if (React.isValidElement(value)) return value; if (typeof value === 'object') return <details className="cell-details"><summary>View values</summary><pre>{JSON.stringify(value,null,2)}</pre></details>; return value; }
function resourceReference(type,id) { return [type,id].filter(Boolean).join(' · ') || '—'; }
function shortResourceReference(type, id, resourcesById) {
  let label = id || '';
  if (label.startsWith('arn:')) {
    const resource = resourcesById.get(id);
    const arnResource = label.split(':').slice(5).join(':');
    if (type === 'LoadBalancerListener') {
      const loadBalancerName = arnResource.split('/')[2];
      label = resource?.protocol && resource?.port
        ? `${loadBalancerName} (${resource.protocol}:${resource.port})`
        : `${loadBalancerName} (${arnResource.split('/').pop()})`;
    } else {
      label = resource?.name || arnResource.split(/[/:]/).pop() || id;
    }
  }
  return `${formatResourceType(type || 'Resource')} ${label}`.trim();
}
function shouldDisplayGraphWarning(warning) {
  if (warning?.code !== 'GRAPH_CYCLE' || !Array.isArray(warning.resources) || warning.resources.length !== 2) return true;
  const [first,second] = warning.resources;
  return JSON.stringify(first) !== JSON.stringify(second);
}
const relationshipPhrases = new Map([
  ['uses', 'uses'],
  ['belongs_to', 'belongs to'],
  ['associated_with', 'is associated with'],
  ['attached_to', 'is attached to'],
  ['protected_by', 'is protected by'],
  ['runs_in', 'runs in'],
  ['effective_for', 'is effective for'],
  ['has_instance_profile', 'has instance profile'],
  ['includes_role', 'includes role'],
  ['routes_to', 'routes to'],
  ['assumes_role', 'assumes role'],
  ['triggers', 'triggers'],
  ['forwards_to', 'forwards to'],
  ['registers_target', 'registers target'],
  ['has_listener', 'has listener'],
  ['ingress_rule_references', 'has an ingress rule referencing'],
]);

function formatConnection(connection, resourcesById) {
  const source = shortResourceReference(connection.source_type, connection.source, resourcesById);
  const target = shortResourceReference(connection.target_type, connection.target, resourcesById);
  const phrase = relationshipPhrases.get(connection.relationship);
  return phrase
    ? `${source} ${phrase} ${target}`
    : `${source} → ${target} (${formatHeader(connection.relationship || 'Connection')})`;
}
function measurementValue(value, unit) {
  if (value == null) return '—';
  if (unit === 'Percent' && Number.isFinite(value)) return `${value.toFixed(2)}%`;
  return unit ? `${value} ${unit}` : String(value);
}
function formatResourceType(value) { return formatHeader(value); }
function formatHeader(value) { return String(value).replace(/[_-]+/g,' ').replace(/\b\w/g, character=>character.toUpperCase()); }
function formatEvidence(value) { if (value == null) return '—'; return typeof value==='string' ? value : JSON.stringify(value); }
function formatDate(value) { if (!value) return '—'; const date=new Date(value); return Number.isNaN(date.valueOf()) ? String(value) : date.toLocaleString(); }

createRoot(document.getElementById('root')).render(<App/>);

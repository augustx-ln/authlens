import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { PrintableCaptureReport } from './PrintableCaptureReport'
import './Reports.css'

type Capture = { id: string; title: string; notes: string; review: string; status: string; createdAtMs: number; updatedAtMs: number; eventCount: number; firstSequence?: number | null; lastSequence?: number | null }
type Count = { label: string; count: number }
type Finding = { id: string; title: string; severity: string; source: string; evidence: string; firstMs: number; lastMs: number; count: number; eventIds?: number[]; technique: string; techniqueName: string; triageStatus?: string; assignee?: string; analystNote?: string }
export type Report = { generatedAtMs: number; capture: Capture; eventTypes: Count[]; topSources: Count[]; findings: Finding[]; httpErrors: number }

const when = (value: number) => new Date(value).toLocaleString()
const words = (value: string) => value.replaceAll('_', ' ').replaceAll('-', ' ')
const slug = (value: string) => value.toLowerCase().replace(/[^a-z0-9]+/g, '-')
const triage = (value = 'new') => value === 'false_positive' ? 'False positive' : words(value).replace(/^\w/, letter => letter.toUpperCase())
const severityWeight = (value: string) => value.toLowerCase() === 'high' ? 0 : value.toLowerCase() === 'medium' ? 1 : 2
const eventTypeLabel = (value: string) => ({ network: 'Network', dns: 'DNS', http: 'HTTP', connection: 'TCP', host: 'Host', icmp: 'ICMP' }[value.toLowerCase()] || triage(value))
const attackTactics: Record<string, string[]> = {
  'T1018': ['Discovery'], 'T1046': ['Discovery'], 'T1048': ['Exfiltration'], 'T1053.005': ['Execution', 'Persistence', 'Privilege Escalation'],
  'T1135': ['Discovery'],
  'T1059.001': ['Execution'], 'T1071.004': ['Command and Control'], 'T1078': ['Initial Access', 'Persistence', 'Privilege Escalation', 'Stealth'],
  'T1110.001': ['Credential Access'], 'T1110.004': ['Credential Access'], 'T1136.001': ['Persistence'], 'T1190': ['Initial Access'],
  'T1499.003': ['Impact'], 'T1550.004': ['Lateral Movement'], 'T1595': ['Reconnaissance'], 'T1595.003': ['Reconnaissance'],
  'T1657': ['Impact'], 'T1685.001': ['Defense Impairment'], 'T1685.005': ['Defense Impairment'], 'T1098.007': ['Persistence', 'Privilege Escalation'],
}
const attackReference = (finding: Finding) => {
  const technique = /^T\d{4}(?:\.\d{3})?$/.test(finding.technique) ? finding.technique : ''
  return {
    framework: 'MITRE ATT&CK Enterprise',
    techniqueId: technique || null,
    techniqueName: finding.techniqueName || null,
    tactics: attackTactics[technique] ?? [],
    status: technique ? (attackTactics[technique] ? 'mapped' : 'tactic_metadata_unavailable') : 'custom_signal',
    url: technique ? `https://attack.mitre.org/techniques/${technique.replace('.', '/')}/` : null,
  }
}

function ReportIcon({ name }: { name: 'print' | 'download' }) {
  return name === 'print'
    ? <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><path d="M5.5 7V3.5h9V7M5 14H3.5V8.5h13V14H15M5.5 11.5h9v5h-9z" /><path d="M14.5 10.5h.01" /></svg>
    : <svg viewBox="0 0 20 20" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true"><path d="M10 3.5v9m0 0 3.5-3.5M10 12.5 6.5 9M4 14.5v2h12v-2" /></svg>
}

export default function Reports() {
  const [sessions, setSessions] = useState<Capture[]>([])
  const [selected, setSelected] = useState('')
  const [report, setReport] = useState<Report | null>(null)
  const [loadingSessions, setLoadingSessions] = useState(true)
  const [loadingReport, setLoadingReport] = useState(false)
  const [error, setError] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null)
  const reportRequest = useRef<AbortController | null>(null)

  const load = useCallback(async (id: string) => {
    if (!id) return
    reportRequest.current?.abort()
    const controller = new AbortController()
    reportRequest.current = controller
    setSelected(id)
    setReport(null)
    setError('')
    setSeverityFilter('all')
    setStatusFilter('all')
    setExpandedFindingId(null)
    setLoadingReport(true)
    try {
      const response = await fetch('/api/reports/' + encodeURIComponent(id), { cache: 'no-store', signal: controller.signal })
      if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Report returned ${response.status}`)
      const result = await response.json() as Report
      if (!controller.signal.aborted) setReport(result)
    } catch (reason) {
      if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Could not build the report.')
    } finally {
      if (!controller.signal.aborted) setLoadingReport(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    let active = true
    async function loadSessions() {
      setLoadingSessions(true)
      setError('')
      try {
        const response = await fetch('/api/capture-sessions', { cache: 'no-store', signal: controller.signal })
        if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Capture sessions returned ${response.status}`)
        const data = await response.json() as Capture[]
        if (!active) return
        setSessions(data)
        const first = data[0]?.id || ''
        if (first) void load(first)
        else setError('No saved capture sessions are available for reporting.')
      } catch (reason) {
        if (active && !controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Could not load capture sessions.')
      } finally {
        if (active) setLoadingSessions(false)
      }
    }
    void loadSessions()
    return () => {
      active = false
      controller.abort()
      reportRequest.current?.abort()
    }
  }, [load])

  const orderedFindings = useMemo(() => report ? [...report.findings].sort((a, b) => severityWeight(a.severity) - severityWeight(b.severity) || b.lastMs - a.lastMs) : [], [report])
  const visibleFindings = useMemo(() => orderedFindings.filter(finding => {
    const severityMatches = severityFilter === 'all' || finding.severity.toLowerCase() === severityFilter
    const statusMatches = statusFilter === 'all' || (finding.triageStatus || 'new') === statusFilter
    return severityMatches && statusMatches
  }), [orderedFindings, severityFilter, statusFilter])
  const highFindings = report?.findings.filter(finding => finding.severity.toLowerCase() === 'high').length ?? 0
  const needsReview = report?.findings.filter(finding => (finding.triageStatus || 'new') === 'new').length ?? 0
  const reviewedFindings = report?.findings.length ? report.findings.length - needsReview : 0
  const activeExpandedId = expandedFindingId === null ? visibleFindings[0]?.id ?? '' : expandedFindingId
  const timelineFindings = useMemo(() => report ? [...report.findings].sort((a, b) => a.firstMs - b.firstMs || a.lastMs - b.lastMs) : [], [report])
  const tacticCoverage = useMemo(() => {
    const counts = new Map<string, number>()
    for (const finding of report?.findings ?? []) {
      for (const tactic of new Set(attackReference(finding).tactics)) counts.set(tactic, (counts.get(tactic) ?? 0) + 1)
    }
    return [...counts].sort(([left], [right]) => left.localeCompare(right))
  }, [report])
  const mappedFindingCount = report?.findings.filter(finding => Boolean(attackReference(finding).techniqueId)).length ?? 0

  function download() {
    if (!report) return
    const summary = report.findings.length
      ? `${report.findings.length} detection findings were recorded; ${highFindings} are high severity and ${needsReview} are new.`
      : 'No detector findings were recorded. This describes the available telemetry and does not establish that no suspicious activity occurred.'
    const exportReport = {
      reportFormat: 'authlens.attack-investigation-report',
      schemaVersion: 2,
      framework: { name: 'MITRE ATT&CK Enterprise', purpose: 'Behavior classification', mappingNote: 'A technique mapping describes the detector classification; it does not prove adversary identity, intent, or successful compromise.' },
      assessment: { summary, findingCount: report.findings.length, highSeverityFindings: highFindings, newFindings: needsReview, reviewedFindings },
      scope: { captureId: report.capture.id, title: report.capture.title, status: report.capture.status, reviewStatus: report.capture.review, start: new Date(report.capture.createdAtMs).toISOString(), end: new Date(report.capture.updatedAtMs).toISOString(), eventCount: report.capture.eventCount, firstSequence: report.capture.firstSequence ?? null, lastSequence: report.capture.lastSequence ?? null },
      coverage: { observedTelemetry: report.eventTypes, topObservedSources: report.topSources, topSourceLimit: 10, httpErrors: report.httpErrors, eventDetailScope: 'This report contains aggregated capture telemetry and finding evidence references, not every archived event. Use the capture export for the complete event stream.' },
      findingTimeline: timelineFindings.map(finding => ({ findingId: finding.id, title: finding.title, firstSeen: new Date(finding.firstMs).toISOString(), lastSeen: new Date(finding.lastMs).toISOString(), source: finding.source, occurrences: finding.count, attack: attackReference(finding) })),
      capture: report.capture,
      generatedAtMs: report.generatedAtMs,
      eventTypes: report.eventTypes,
      topSources: report.topSources,
      findings: report.findings.map(finding => ({ ...finding, attack: attackReference(finding), evidenceSequenceReferences: finding.eventIds ?? [] })),
      httpErrors: report.httpErrors,
    }
    const blob = new Blob([JSON.stringify(exportReport, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `authlens-report-${report.capture.id}-${new Date(report.generatedAtMs).toISOString().replaceAll(':', '-')}.json`
    anchor.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return <section className="capture-report" aria-label="Capture investigation report">
    <div className="report-toolbar">
      <label className="report-capture-select"><span>CAPTURE</span><select value={selected} onChange={event => void load(event.target.value)} disabled={loadingSessions || sessions.length === 0} aria-label="Choose a capture session">
        {sessions.map(session => <option key={session.id} value={session.id}>{session.title}</option>)}
      </select></label>
      <div className="report-actions"><button className="report-action-secondary" type="button" disabled={!report || loadingReport} onClick={() => window.print()}><ReportIcon name="print" />Print / save PDF</button><button className="report-action-primary" type="button" disabled={!report || loadingReport} onClick={download}><ReportIcon name="download" />Export JSON</button></div>
    </div>

    {loadingSessions && <div className="report-state" role="status"><span className="report-spinner" />Loading saved captures…</div>}
    {loadingReport && <div className="report-state report-state-loading" role="status" aria-busy="true"><span className="report-spinner" /><div><strong>Building report</strong><span>Loading archived findings and telemetry…</span></div></div>}
    {!loadingSessions && !loadingReport && error && <div className="report-state report-state-error" role="alert"><div><strong>Report unavailable</strong><span>{error}</span></div>{selected && <button type="button" onClick={() => void load(selected)}>Try again</button>}</div>}

    {report && <div className="report-document">
      <header className="report-record">
        <div className="report-record-main"><span className="report-kicker">ATT&amp;CK-ALIGNED INVESTIGATION REPORT</span><div className="report-record-status"><span className={'report-status is-capture-' + slug(report.capture.status)}>{words(report.capture.status)}</span><span className={'report-status is-review-' + slug(report.capture.review)}>{triage(report.capture.review)}</span></div><h2>{report.capture.title}</h2><p><span>Capture ID</span><code>{report.capture.id}</code></p></div>
        <div className="report-generated"><span>Report generated</span><time dateTime={new Date(report.generatedAtMs).toISOString()}>{when(report.generatedAtMs)}</time></div>
      </header>

      <section className="report-assessment" aria-labelledby="report-assessment-title">
        <div><span className="report-section-label">ASSESSMENT</span><h3 id="report-assessment-title">Executive summary</h3><p>{report.findings.length ? `${report.findings.length} detection ${report.findings.length === 1 ? 'finding was' : 'findings were'} recorded in this capture. ${highFindings} high-severity finding${highFindings === 1 ? '' : 's'} and ${needsReview} new finding${needsReview === 1 ? '' : 's'} need priority review.` : 'No detector findings were recorded in this capture. This describes the available telemetry; it does not establish that no suspicious activity occurred.'}</p><p className="report-method-note">ATT&amp;CK mappings classify detector-observed behavior. They do not establish attribution, intent, or successful compromise.</p></div>
        <div className="report-assessment-stats"><div><span>Events</span><strong>{report.capture.eventCount.toLocaleString()}</strong></div><div><span>Findings</span><strong>{report.findings.length.toLocaleString()}</strong></div><div><span>High severity</span><strong>{highFindings.toLocaleString()}</strong></div><div><span>Needs review</span><strong>{needsReview.toLocaleString()}</strong></div></div>
      </section>

      <section className="report-section report-scope" aria-labelledby="report-scope-title">
        <div className="report-section-heading"><div><span className="report-section-label">COLLECTION SCOPE</span><h3 id="report-scope-title">Capture coverage</h3></div><span>{report.eventTypes.length} telemetry types</span></div>
        <div className="report-scope-grid"><div><span>Capture window</span><strong>{when(report.capture.createdAtMs)}<i> to </i>{when(report.capture.updatedAtMs)}</strong></div><div><span>Sequence range</span><strong>{report.capture.firstSequence != null && report.capture.lastSequence != null ? `${report.capture.firstSequence.toLocaleString()}–${report.capture.lastSequence.toLocaleString()}` : 'No event sequence recorded'}</strong></div><div><span>Findings reviewed</span><strong>{reviewedFindings.toLocaleString()} of {report.findings.length.toLocaleString()}</strong></div><div><span>HTTP errors</span><strong>{report.httpErrors.toLocaleString()} responses with status 4xx/5xx</strong></div></div>
      </section>

      <div className="report-main-grid">
      <section className="report-findings-panel" aria-labelledby="report-findings-title">
        <div className="report-findings-toolbar"><div><span className="report-section-label">DETECTION EVIDENCE</span><h3 id="report-findings-title">Findings and evidence</h3><span>{visibleFindings.length} of {orderedFindings.length} shown</span></div><div className="report-filters"><label><span>Severity</span><select value={severityFilter} onChange={event => { setSeverityFilter(event.target.value); setExpandedFindingId(null) }} aria-label="Filter findings by severity"><option value="all">All</option><option value="high">High</option><option value="medium">Medium</option><option value="info">Info</option></select></label><label><span>Status</span><select value={statusFilter} onChange={event => { setStatusFilter(event.target.value); setExpandedFindingId(null) }} aria-label="Filter findings by triage status"><option value="all">All</option><option value="new">New</option><option value="acknowledged">Acknowledged</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select></label></div></div>
        {orderedFindings.length ? <div className="report-findings-list">{orderedFindings.map(finding => {
          const expanded = activeExpandedId === finding.id
          const matchesFilters = visibleFindings.includes(finding)
          const detailsId = 'report-finding-details-' + slug(finding.id)
          const attack = attackReference(finding)
          const eventIds = finding.eventIds ?? []
          return <article className={'report-finding ' + (expanded ? 'is-expanded' : '') + (matchesFilters ? '' : ' is-filtered')} key={finding.id}>
            <button className="report-finding-summary" type="button" aria-expanded={expanded} aria-controls={detailsId} onClick={() => setExpandedFindingId(expanded ? '' : finding.id)}>
              <span className={'report-severity is-' + slug(finding.severity)}>{finding.severity}</span>
              <span className="report-finding-summary-main"><strong>{finding.title}</strong><span>{finding.source} · {finding.count.toLocaleString()} {finding.count === 1 ? 'occurrence' : 'occurrences'}</span></span>
              <span className={'report-triage is-' + slug(finding.triageStatus || 'new')}>{triage(finding.triageStatus)}</span>
              <time dateTime={new Date(finding.lastMs).toISOString()}>Latest {when(finding.lastMs)}</time>
              <span className="report-expand-mark" aria-hidden="true">{expanded ? '−' : '+'}</span>
            </button>
            <div id={detailsId} className={'report-finding-details' + (expanded ? '' : ' is-collapsed')} role="region" aria-label={'Details for ' + finding.title}>
              <div className="report-finding-facts"><div><span>First seen</span><strong>{when(finding.firstMs)}</strong></div><div><span>Last seen</span><strong>{when(finding.lastMs)}</strong></div><div><span>ATT&amp;CK tactic</span><strong>{attack.tactics.length ? attack.tactics.join(' · ') : attack.techniqueId ? 'Tactic metadata unavailable; verify the reference' : 'No ATT&CK tactic assigned'}</strong></div><div><span>Technique / sub-technique</span><strong>{attack.techniqueId && attack.url ? <a href={attack.url} target="_blank" rel="noreferrer">{attack.techniqueId} · {finding.techniqueName || 'View technique'}</a> : `${finding.techniqueName || 'Custom lab signal'} · no ATT&CK technique assigned`}</strong></div>{finding.assignee && <div><span>Assigned to</span><strong>{finding.assignee}</strong></div>}</div>
              <div className="report-finding-evidence"><strong>Evidence</strong><p>{finding.evidence || 'No evidence text was recorded for this finding.'}</p></div>
              <div className="report-finding-references"><strong>Supporting event sequences · {eventIds.length.toLocaleString()}</strong>{eventIds.length ? <><code>{eventIds.slice(0, 8).join(', ')}</code>{eventIds.length > 8 && <span>{(eventIds.length - 8).toLocaleString()} additional sequence references are included in the JSON export.</span>}</> : <span>No sequence references were recorded for this finding.</span>}</div>
              {finding.analystNote && <div className="report-finding-note"><strong>Analyst note</strong><p>{finding.analystNote}</p></div>}
            </div>
          </article>
        })}</div> : <div className="report-empty"><strong>No findings were recorded</strong><p>The capture contains no findings from the enabled detector rules.</p></div>}
        {orderedFindings.length > 0 && visibleFindings.length === 0 && <div className="report-empty is-filter-empty"><strong>No findings match these filters</strong><p>Change the severity or status filters to broaden the results.</p></div>}
      </section>

      <aside className="report-context-rail" aria-label="Report coverage and context">
      <section className="report-section report-attack-coverage" aria-labelledby="report-attack-title">
        <div className="report-section-heading"><div><span className="report-section-label">MITRE ATT&amp;CK</span><h3 id="report-attack-title">Tactic coverage</h3></div><span>{tacticCoverage.length} tactics · {mappedFindingCount} mapped</span></div>
        {tacticCoverage.length ? <div className="report-tactic-list">{tacticCoverage.map(([tactic, count]) => <div className="report-tactic" key={tactic}><span>{tactic}</span><strong>{count} {count === 1 ? 'finding' : 'findings'}</strong></div>)}</div> : <p className="report-section-empty">No current finding has an ATT&amp;CK tactic mapping. Custom lab signals remain visible in findings.</p>}
        {mappedFindingCount < report.findings.length && <p className="report-method-note">{report.findings.length - mappedFindingCount} custom finding{report.findings.length - mappedFindingCount === 1 ? ' has' : 's have'} no ATT&amp;CK technique assigned; no tactic is inferred.</p>}
      </section>

      <details className="report-section report-timeline" aria-labelledby="report-timeline-title">
        <summary className="report-section-heading"><div><span className="report-section-label">CHRONOLOGY</span><h3 id="report-timeline-title">Finding timeline</h3></div><span>{timelineFindings.length} finding windows · expand</span></summary>
        {timelineFindings.length ? <div className="report-table-wrap"><table className="report-table"><thead><tr><th scope="col">First seen</th><th scope="col">Last seen</th><th scope="col">Finding</th><th scope="col">Source</th><th scope="col">ATT&amp;CK</th></tr></thead><tbody>{timelineFindings.map(finding => {
          const attack = attackReference(finding)
          return <tr key={finding.id}><td>{when(finding.firstMs)}</td><td>{when(finding.lastMs)}</td><td><strong>{finding.title}</strong><small>{finding.count.toLocaleString()} {finding.count === 1 ? 'occurrence' : 'occurrences'}</small></td><td><code>{finding.source}</code></td><td>{attack.techniqueId ? <a href={attack.url ?? undefined} target="_blank" rel="noreferrer">{attack.techniqueId} · {finding.techniqueName}</a> : <span className="report-unmapped">Custom lab signal</span>}</td></tr>
        })}</tbody></table></div> : <p className="report-section-empty">No finding windows were recorded for this capture.</p>}
      </details>

      <section className="report-section report-coverage" aria-labelledby="report-telemetry-title">
        <div className="report-section-heading"><div><span className="report-section-label">OBSERVED DATA</span><h3 id="report-telemetry-title">Telemetry and sources</h3></div><span>Top sources list is limited to 10</span></div>
        <div className="report-coverage-grid"><div className="report-coverage-panel"><h4>Telemetry mix</h4><div className="report-coverage-scroll">{report.eventTypes.length ? <table className="report-context-table"><thead><tr><th scope="col">Type</th><th scope="col">Events</th></tr></thead><tbody>{report.eventTypes.map(item => <tr key={item.label}><th scope="row">{eventTypeLabel(item.label)}</th><td>{item.count.toLocaleString()}</td></tr>)}</tbody></table> : <p className="report-context-empty">No telemetry breakdown is available.</p>}</div></div><div className="report-coverage-panel"><h4>Top observed sources</h4><div className="report-coverage-scroll">{report.topSources.length ? <table className="report-context-table"><thead><tr><th scope="col">Source</th><th scope="col">Events</th></tr></thead><tbody>{report.topSources.map(item => <tr key={item.label}><th scope="row"><code>{item.label}</code></th><td>{item.count.toLocaleString()}</td></tr>)}</tbody></table> : <p className="report-context-empty">No source summary is available.</p>}</div></div></div>
        <p className="report-coverage-note">This report summarizes detector findings and capture-level telemetry; it does not reproduce every archived event. Use the capture event export when the full event record is required.</p>
      </section>

      {report.capture.notes?.trim() && <section className="report-section report-analyst-notes" aria-labelledby="report-notes-title"><div className="report-section-heading"><div><span className="report-section-label">INVESTIGATOR INPUT</span><h3 id="report-notes-title">Analyst notes and conclusion</h3></div></div><p>{report.capture.notes}</p></section>}
      </aside>
      </div>
    </div>}
    {report && <PrintableCaptureReport
      report={report}
      findings={orderedFindings}
      timeline={timelineFindings}
      highFindings={highFindings}
      needsReview={needsReview}
      attackReference={attackReference}
      triage={triage}
      eventTypeLabel={eventTypeLabel}
    />}
  </section>
}

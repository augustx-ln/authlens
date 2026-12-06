import { memo } from 'react'
import { createPortal } from 'react-dom'
import type { Report } from './Reports'
import './PrintableCaptureReport.css'

type Finding = Report['findings'][number]

type Props = {
  report: Report
  findings: Finding[]
  timeline: Finding[]
  highFindings: number
  needsReview: number
  attackReference: (finding: Finding) => { techniqueId: string | null; url: string | null; tactics: string[] }
  triage: (status?: string) => string
  eventTypeLabel: (type: string) => string
}

const count = (value: number) => value.toLocaleString('en-US')
const timestamp = (value: number) => new Date(value).toISOString().slice(0, 19).replace('T', ' ')

function sequenceRanges(eventIds: number[]) {
  const ranges: { first: number; last: number }[] = []
  for (const id of [...new Set(eventIds)].sort((a, b) => a - b)) {
    const range = ranges.at(-1)
    if (range && id === range.last + 1) range.last = id
    else ranges.push({ first: id, last: id })
  }
  return ranges.map(({ first, last }) => first === last ? String(first) : `${first}–${last}`).join(', ')
}

export const PrintableCaptureReport = memo(function PrintableCaptureReport({ report, findings, timeline, highFindings, needsReview, attackReference, triage, eventTypeLabel }: Props) {
  const { capture } = report
  const findingNumbers = new Map(findings.map((finding, index) => [finding.id, index + 1]))
  const mappedFindings = findings.filter(finding => attackReference(finding).techniqueId).length
  const notes = capture.notes?.trim()

  return createPortal(<article className="capture-print-document" aria-label="Printable capture investigation report">
    <header>
      <p className="print-report-label">AuthLens</p>
      <h1>Capture investigation report</h1>
      <p className="print-report-capture">{capture.title}</p>
      <p className="print-report-metadata"><strong>Capture ID</strong> {capture.id} · <strong>Generated</strong> {timestamp(report.generatedAtMs)} UTC</p>
    </header>

    <section>
      <h2>1. Executive summary</h2>
      <p>AuthLens recorded <strong>{count(capture.eventCount)} events</strong> and <strong>{count(findings.length)} detection findings</strong> during this capture.</p>
      {findings.length > 0 && <p>{count(highFindings)} of those findings are rated high severity. {count(needsReview)} are new and awaiting triage.</p>}
      {notes && <p><strong>Analyst notes.</strong> <span className="print-report-note">{notes}</span></p>}
    </section>

    <section>
      <h2>2. Collection scope</h2>
      <dl className="print-report-scope">
        <div><dt>Capture window (UTC)</dt><dd>{timestamp(capture.createdAtMs)} to {timestamp(capture.updatedAtMs)}</dd></div>
        <div><dt>Capture status</dt><dd>{triage(capture.status)} · {triage(capture.review)}</dd></div>
        <div><dt>Event sequence range</dt><dd>{capture.firstSequence != null && capture.lastSequence != null ? `${count(capture.firstSequence)}–${count(capture.lastSequence)}` : 'No events with sequence numbers'}</dd></div>
        <div><dt>Telemetry</dt><dd>{count(report.eventTypes.length)} event types · {count(report.httpErrors)} HTTP 4xx/5xx responses</dd></div>
      </dl>
    </section>

    <section>
      <h2>3. Findings and evidence</h2>
      {findings.length ? <p className="print-report-metadata">{count(mappedFindings)} of {count(findings.length)} findings have MITRE ATT&amp;CK Enterprise mappings. Mappings classify observed behavior. Attribution and compromise require additional evidence.</p> : <p>No findings were recorded by the enabled detection rules.</p>}
      {findings.map((finding, index) => {
        const attack = attackReference(finding)
        const eventIds = finding.eventIds ?? []
        return <section className="print-report-finding" id={`print-finding-${index + 1}`} key={finding.id}>
          <div className="print-report-finding-heading">
            <h3>{index + 1}. {finding.title}</h3>
            <p className="print-report-metadata"><strong>{triage(finding.severity)} severity</strong> · {triage(finding.triageStatus)}{finding.assignee && ` · Assigned to ${finding.assignee}`}</p>
            <p><strong>Observed source</strong> {finding.source || 'Unavailable'} · <strong>Occurrences</strong> {count(finding.count)}</p>
            <p><strong>ATT&amp;CK</strong> {attack.techniqueId && attack.url ? <><a href={attack.url}>{attack.techniqueId}{finding.techniqueName && ` · ${finding.techniqueName}`}</a>{attack.tactics.length > 0 && ` (${attack.tactics.join(', ')})`}</> : 'Unmapped lab finding'}</p>
          </div>
          <p className="print-report-note"><strong>Evidence.</strong> {finding.evidence || 'Evidence summary unavailable.'}</p>
          <p><strong>Event sequences.</strong> {eventIds.length ? sequenceRanges(eventIds) : 'No sequence references recorded.'}</p>
          {finding.analystNote && <p className="print-report-note"><strong>Analyst note.</strong> {finding.analystNote}</p>}
        </section>
      })}
    </section>

    {timeline.length > 0 && <section>
      <h2>4. Finding timeline (UTC)</h2>
      <table className="print-report-timeline">
        <thead><tr><th scope="col">Finding</th><th scope="col">First seen</th><th scope="col">Last seen</th></tr></thead>
        <tbody>{timeline.map(finding => {
          const number = findingNumbers.get(finding.id)
          return <tr key={finding.id}><th scope="row"><a href={`#print-finding-${number}`}>{number}. {finding.title}</a></th><td>{timestamp(finding.firstMs)}</td><td>{timestamp(finding.lastMs)}</td></tr>
        })}</tbody>
      </table>
    </section>}

    <section className="print-report-appendix">
      <h2>{timeline.length ? '5' : '4'}. Telemetry appendix</h2>
      <div className="print-report-appendix-tables">
        {([
          ['Events by telemetry type', 'Type', report.eventTypes.map(item => ({ ...item, label: eventTypeLabel(item.label) }))],
          ['Top observed sources', 'Source', report.topSources],
        ] as const).map(([title, label, items]) => <section key={title}>
          <h3>{title}</h3>
          {items.length ? <table className="print-report-counts">
            <thead><tr><th scope="col">{label}</th><th scope="col">Events</th></tr></thead>
            <tbody>{items.map(item => <tr key={item.label}><th scope="row">{item.label}</th><td>{count(item.count)}</td></tr>)}</tbody>
          </table> : <p>No records available.</p>}
        </section>)}
      </div>
      <p className="print-report-metadata print-report-appendix-note">Use the capture ID and event sequences to locate supporting records in AuthLens. Export the capture for the full event stream.</p>
    </section>
  </article>, document.body)
})

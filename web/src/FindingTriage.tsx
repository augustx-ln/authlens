import { useState } from 'react'
import type { FormEvent } from 'react'

export type TriageFinding = {
  id: string
  triageStatus?: string
  assignee?: string
  analystNote?: string
  triageUpdatedMs?: number
}

export default function FindingTriage({ finding, onSaved }: { finding: TriageFinding; onSaved: (finding: TriageFinding) => void }) {
  const [status, setStatus] = useState(finding.triageStatus || 'new')
  const [assignee, setAssignee] = useState(finding.assignee || '')
  const [note, setNote] = useState(finding.analystNote || '')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')

  async function save(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setMessage('')
    try {
      const response = await fetch('/api/findings/' + encodeURIComponent(finding.id), {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ triageStatus: status, assignee, analystNote: note }),
      })
      if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Finding update returned ${response.status}`)
      const updated = await response.json() as TriageFinding
      onSaved(updated)
      setMessage('Triage saved to this capture.')
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not save finding triage.')
    } finally {
      setBusy(false)
    }
  }

  return <form className="live-triage-form" onSubmit={save}>
    <span className="live-kicker">ANALYST TRIAGE</span>
    <div className="live-triage-fields">
      <label><span>Status</span><select value={status} onChange={event => setStatus(event.target.value)}><option value="new">New</option><option value="acknowledged">Acknowledged</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select></label>
      <label><span>Owner</span><input maxLength={80} value={assignee} onChange={event => setAssignee(event.target.value)} placeholder="Analyst name" /></label>
    </div>
    <label><span>Analyst note</span><textarea maxLength={5000} value={note} onChange={event => setNote(event.target.value)} placeholder="Decision, evidence reviewed, and next action" /></label>
    <div className="live-triage-actions"><button type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save triage'}</button>{message && <span role="status">{message}</span>}</div>
  </form>
}

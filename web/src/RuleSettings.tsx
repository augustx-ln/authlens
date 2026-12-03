import { useEffect, useMemo, useState } from 'react'
import './RuleSettings.css'

type RuleSetting = {
  key: string
  title: string
  enabled: boolean
  severity: 'High' | 'Medium' | 'Info'
  technique: string
  techniqueName: string
}

export default function RuleSettings() {
  const [rules, setRules] = useState<RuleSetting[]>([])
  const [query, setQuery] = useState('')
  const [saving, setSaving] = useState('')
  const [message, setMessage] = useState('Loading rule configuration…')

  useEffect(() => {
    let active = true
    fetch('/api/rules', { cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Rules returned ${response.status}`)
        return response.json() as Promise<RuleSetting[]>
      })
      .then(data => { if (active) { setRules(data); setMessage('') } })
      .catch(error => { if (active) setMessage(error instanceof Error ? error.message : 'Could not load rules.') })
    return () => { active = false }
  }, [])

  const visible = useMemo(() => {
    const term = query.trim().toLowerCase()
    if (!term) return rules
    return rules.filter(rule => [rule.title, rule.key, rule.technique, rule.techniqueName].join(' ').toLowerCase().includes(term))
  }, [query, rules])

  function change(key: string, update: Partial<RuleSetting>) {
    setRules(current => current.map(rule => rule.key === key ? { ...rule, ...update } : rule))
  }

  async function save(rule: RuleSetting) {
    setSaving(rule.key)
    setMessage('')
    try {
      const response = await fetch('/api/rules/' + encodeURIComponent(rule.key), {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ enabled: rule.enabled, severity: rule.severity }),
      })
      if (!response.ok) throw new Error((await response.text()).slice(0, 200) || `Rule update returned ${response.status}`)
      const updated = await response.json() as RuleSetting
      change(rule.key, updated)
      setMessage(`${updated.title} saved.`)
    } catch (error) {
      setMessage(error instanceof Error ? error.message : 'Could not save rule.')
    } finally {
      setSaving('')
    }
  }

  return <section className="live-panel rule-settings" aria-labelledby="rule-settings-title">
    <div className="live-panel-heading"><div><span className="live-kicker">DETECTION ENGINE</span><h2 id="rule-settings-title">Rule configuration</h2></div><span>{rules.filter(rule => rule.enabled).length} of {rules.length} enabled</span></div>
    <div className="rule-settings-toolbar"><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search rules or ATT&CK mappings" aria-label="Search detection rules" /><p>Changes apply to new detections. Disabling a rule removes its active finding but preserves archived evidence.</p></div>
    {message && <div className="rule-settings-message" role="status">{message}</div>}
    <div className="rule-settings-list">
      {visible.map(rule => <div className="rule-settings-row" key={rule.key}>
        <label className="rule-switch"><input type="checkbox" checked={rule.enabled} onChange={event => change(rule.key, { enabled: event.target.checked })} /><span aria-hidden="true" /></label>
        <div><strong>{rule.title}</strong><small>{rule.technique ? `${rule.technique} · ${rule.techniqueName}` : rule.techniqueName}</small><code>{rule.key}</code></div>
        <select value={rule.severity} onChange={event => change(rule.key, { severity: event.target.value as RuleSetting['severity'] })} aria-label={`${rule.title} severity`}><option value="High">High</option><option value="Medium">Medium</option><option value="Info">Info</option></select>
        <button type="button" disabled={saving === rule.key} onClick={() => void save(rule)}>{saving === rule.key ? 'Saving…' : 'Save'}</button>
      </div>)}
      {!visible.length && !message && <p className="rule-settings-empty">No rules match this search.</p>}
    </div>
  </section>
}

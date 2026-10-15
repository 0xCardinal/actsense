import React, { useEffect, useState } from 'react'
import { isDismissed, useDismissals, verdictOf } from '../dismissals'
import './FindingPage.css'

const ACRONYMS = { ai: 'AI', llm: 'LLM', mcp: 'MCP', github: 'GitHub', cvss: 'CVSS' }
const titleOf = (type) => String(type || 'finding').split('_')
  .map(w => ACRONYMS[w] || w.charAt(0).toUpperCase() + w.slice(1)).join(' ')
const CLASS_LABEL = {
  input_exec: 'Injection', code_exec: 'Untrusted code execution', agent: 'AI agent',
  output_tamper: 'Output tampering', supply_chain: 'Supply chain', secret_exposure: 'Secret exposure',
  privilege: 'Token privileges', hygiene: 'Configuration',
}
const VERDICT_LABEL = { true_positive: 'True positive', false_positive: 'False positive' }
const AI_LABEL = { confirmed: 'Confirmed', false_positive: 'False positive', severity_changed: 'Severity changed' }
const score = (v) => (typeof v === 'number' ? v.toFixed(1) : '–')

// Docs prose uses `code` and **bold**; render both, everything else as text.
function Prose({ text }) {
  if (!text) return null
  return String(text).split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((part, i) => {
    if (part.startsWith('`') && part.endsWith('`')) return <code key={i}>{part.slice(1, -1)}</code>
    if (part.startsWith('**') && part.endsWith('**')) return <strong key={i}>{part.slice(2, -2)}</strong>
    return <React.Fragment key={i}>{part}</React.Fragment>
  })
}

function splitSource(source) {
  const match = /^(.*?)\s*\(([^()]*)\)$/.exec(source || '')
  return match ? [match[1], match[2].split(/,\s*/).filter(Boolean)] : [source, []]
}

function CopyButton({ text, label = 'Copy', className = '' }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return undefined
    const t = setTimeout(() => setCopied(false), 1600)
    return () => clearTimeout(t)
  }, [copied])
  return (
    <button
      type="button"
      className={`fp-btn fp-btn-quiet fp-copy ${copied ? 'is-done' : ''} ${className}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(typeof text === 'function' ? await text() : text)
          setCopied(true)
        } catch {
          // clipboard refused (permissions, insecure context): leave the label as is
        }
      }}
    >
      <span className="fp-copy-label">{copied ? 'Copied' : label}</span>
    </button>
  )
}

function CodeBlock({ language, text }) {
  const lines = String(text || '').split('\n')
  return (
    <div className={`fp-code ${language === 'payload' ? 'is-wrapped' : ''}`}>
      <div className="fp-code-bar">
        <span>{language}</span>
        <CopyButton text={text} />
      </div>
      <pre>
        {lines.map((line, i) => {
          const kind = language === 'diff' && /^[+-]/.test(line) ? (line[0] === '+' ? 'add' : 'del') : ''
          return <span key={i} className={`fp-line ${kind}`}>{line || ' '}{'\n'}</span>
        })}
      </pre>
    </div>
  )
}

function Section({ title, index, children, aside }) {
  return (
    <section className="fp-section" style={{ '--i': index }}>
      <div className="fp-section-head">
        <h2>{title}</h2>
        {aside}
      </div>
      {children}
    </section>
  )
}

function Skeleton() {
  return (
    <div className="fp-skeleton" aria-hidden="true">
      <span style={{ width: '92%' }} />
      <span style={{ width: '78%' }} />
      <span style={{ width: '64%' }} />
    </div>
  )
}

function ReviewRail({ issue, detail, onSelectRelated }) {
  const { analysisId, canReview, canDismiss, setVerdict, validate, dismiss, restore } = useDismissals()
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(null)
  const [error, setError] = useState(null)
  const [dismissing, setDismissing] = useState(false)
  const verdict = verdictOf(issue)
  const ai = issue.ai_validation

  const run = async (label, action) => {
    setBusy(label)
    setError(null)
    try {
      await action()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <aside className="fp-rail" aria-label="Review">
      <div className="fp-panel">
        <div className="fp-panel-head">
          <span className="fp-label">Review</span>
          <span className={`fp-status ${verdict ? `is-${verdict}` : ''}`}>{VERDICT_LABEL[verdict] || 'Unreviewed'}</span>
        </div>
        {issue.verdict?.note && <p className="fp-note">“{issue.verdict.note}”</p>}

        {canReview ? (
          <>
            <label className="fp-field">
              <span>Note</span>
              <input
                type="text"
                maxLength={1000}
                placeholder="Why, for whoever reads this next"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </label>
            <div className="fp-verdicts">
              {['true_positive', 'false_positive'].map(v => (
                <button
                  key={v}
                  type="button"
                  className={`fp-btn ${verdict === v ? 'is-on' : ''}`}
                  aria-pressed={verdict === v}
                  disabled={!!busy}
                  onClick={() => run(v, () => setVerdict([issue.fingerprint], verdict === v ? null : v, note))}
                >
                  {VERDICT_LABEL[v]}
                </button>
              ))}
            </div>
          </>
        ) : (
          <p className="fp-muted">Verdicts are kept per repository or action, so they are not available for a pasted workflow.</p>
        )}

        <div className="fp-divider" />

        <div className="fp-panel-head">
          <span className="fp-label">AI review</span>
          {ai && <span className={`fp-status is-ai-${ai.verdict}`}>{AI_LABEL[ai.verdict] || ai.verdict}</span>}
        </div>
        {ai ? (
          <div className="fp-ai">
            <p>{ai.reasoning}</p>
            {ai.exploit_steps?.length > 0 && <ol>{ai.exploit_steps.map((s, i) => <li key={i}>{s}</li>)}</ol>}
            <span className="fp-meta-line">
              {ai.severity}{ai.cvss ? ` · CVSS ${score(ai.cvss.score)}` : ''} · {ai.model}
            </span>
          </div>
        ) : (
          <p className="fp-muted">Claude reads the whole workflow and judges whether this is reachable.</p>
        )}
        {analysisId && (
          <button type="button" className="fp-btn fp-btn-quiet fp-wide" disabled={!!busy}
            onClick={() => run('ai', () => validate([issue.fingerprint]))}>
            {busy === 'ai' ? 'Reviewing…' : ai ? 'Run AI review again' : 'Run AI review'}
          </button>
        )}

        <div className="fp-divider" />

        <div className="fp-actions">
          {detail?.github_url && (
            <a className="fp-btn fp-btn-quiet" href={detail.github_url} target="_blank" rel="noopener noreferrer">Open on GitHub</a>
          )}
          {analysisId && (
            <CopyButton
              label="Copy report"
              text={async () => {
                const r = await fetch(`/api/analyses/${analysisId}/report?fingerprint=${encodeURIComponent(issue.fingerprint)}`)
                if (!r.ok) throw new Error('report')
                return r.text()
              }}
            />
          )}
          {detail?.rotation_url && (
            <a className="fp-btn fp-btn-quiet" href={detail.rotation_url} target="_blank" rel="noopener noreferrer">Revoke credential</a>
          )}
        </div>

        {(canDismiss || isDismissed(issue)) && (
          <div className="fp-dismiss">
            {isDismissed(issue) ? (
              <>
                <span className="fp-muted">Dismissed{issue.dismissed.reason ? `: ${issue.dismissed.reason}` : ''}</span>
                {canDismiss && (
                  <button type="button" className="fp-link" disabled={!!busy} onClick={() => run('restore', () => restore(issue))}>Restore</button>
                )}
              </>
            ) : dismissing ? (
              <form className="fp-dismiss-form" onSubmit={(e) => { e.preventDefault(); run('dismiss', () => dismiss(issue, note)) }}>
                <span className="fp-muted">Hide this finding from every count{note ? ' with the note above' : ''}?</span>
                <div className="fp-verdicts">
                  <button type="button" className="fp-btn fp-btn-quiet" onClick={() => setDismissing(false)}>Cancel</button>
                  <button type="submit" className="fp-btn fp-btn-danger" disabled={!!busy}>Dismiss</button>
                </div>
              </form>
            ) : (
              <button type="button" className="fp-link" onClick={() => setDismissing(true)}>Dismiss finding</button>
            )}
          </div>
        )}
        {error && <p className="fp-error" role="alert">{error}</p>}
      </div>

      {detail?.related?.length > 0 && (
        <div className="fp-related">
          <span className="fp-label">Same issue elsewhere</span>
          <ul>
            {detail.related.map(r => (
              <li key={r.fingerprint}>
                <button type="button" onClick={() => onSelectRelated(r.fingerprint)}>
                  <span className={`fp-dot sev-${r.severity}`} aria-hidden="true" />
                  <span className="fp-related-where">
                    {r.node}{r.job ? ` · ${r.job}` : ''}{r.line_number ? ` · line ${r.line_number}` : ''}
                  </span>
                  <span className="fp-related-score">{score(r.cvss)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </aside>
  )
}

function FindingPage({ issue: opened, onBack, backLabel, onSelectFingerprint }) {
  const { analysisId, findIssue } = useDismissals()
  const live = opened?.fingerprint ? findIssue(opened.fingerprint) : null
  const issue = live ? { ...opened, ...live } : opened
  const [detail, setDetail] = useState(null)
  const [state, setState] = useState('idle')

  useEffect(() => {
    if (!analysisId || !opened?.fingerprint) {
      setState('idle')
      return undefined
    }
    const controller = new AbortController()
    setState('loading')
    setDetail(null)
    fetch(`/api/analyses/${analysisId}/findings/${encodeURIComponent(opened.fingerprint)}`, { signal: controller.signal })
      .then(r => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(data => { setDetail(data); setState('ready') })
      .catch(err => { if (err.name !== 'AbortError') setState('error') })
    return () => controller.abort()
  }, [analysisId, opened?.fingerprint])

  useEffect(() => { window.scrollTo?.(0, 0) }, [opened?.fingerprint])

  if (!issue) return null
  const path = issue.exploit_path
  const cvss = issue.cvss
  const evidence = Object.entries(issue.evidence || {}).filter(([k, v]) => k !== 'vulnerability' && v !== null && v !== '' && !(Array.isArray(v) && !v.length))
  const location = [detail?.file || issue.nodeLabel || issue.nodeId, issue.line_number && `line ${issue.line_number}`].filter(Boolean).join(' · ')
  const [entry, events] = splitSource(path?.source)
  const poc = detail?.proof_of_concept
  let section = 0

  return (
    <article className="fp" key={issue.fingerprint}>
      <nav className="fp-topbar" aria-label="Finding">
        <button type="button" className="fp-back" onClick={onBack}>
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path d="M13 8H3m0 0 4-4M3 8l4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          {backLabel || 'Back'}
        </button>
        <span className="fp-crumbs">
          {detail?.target && <span>{detail.target}</span>}
          <span>{location}</span>
          {issue.job && <span>{issue.job}</span>}
        </span>
      </nav>

      <header className="fp-hero">
        <div className="fp-hero-main">
          <span className="fp-eyebrow">{CLASS_LABEL[path?.class] || 'Finding'}</span>
          <h1>{titleOf(issue.type)}</h1>
          <p className="fp-lede">{issue.message}</p>
          <div className="fp-chips">
            <span className={`fp-sev sev-${issue.severity}`}>{issue.severity}</span>
            {issue.original_severity && (
              <span className="fp-chip is-gated" title="Lowered by the gates below">rule rated {issue.original_severity}</span>
            )}
            {issue.drift === 'new' && <span className="fp-chip is-new">New since last scan</span>}
            {issue.drift === 'severity_changed' && <span className="fp-chip is-changed">Re-rated since last scan</span>}
            {isDismissed(issue) && <span className="fp-chip">Dismissed</span>}
            <a className="fp-chip is-link" href={`https://actsense.dev/vulnerabilities/${issue.type}`} target="_blank" rel="noopener noreferrer">
              Docs
            </a>
          </div>
        </div>
        {cvss && (
          <div className={`fp-score rating-${cvss.rating}`}>
            <span className="fp-score-value">{score(cvss.score)}</span>
            <span className="fp-score-rating">CVSS 3.1 · {cvss.rating}</span>
            <code className="fp-vector">{cvss.vector.replace('CVSS:3.1/', '')}</code>
          </div>
        )}
      </header>

      <div className="fp-layout">
        <div className="fp-main">
          {path && (
            <Section title="Attack path" index={section++}>
              <ol className="fp-path">
                <li>
                  <span className="fp-step-kind">Entry</span>
                  <span className="fp-step-text">{entry}</span>
                  {events.length > 0 && <span className="fp-events">{events.map(e => <code key={e}>{e}</code>)}</span>}
                </li>
                <li>
                  <span className="fp-step-kind">Runs via</span>
                  <span className="fp-step-text">{path.sink}</span>
                </li>
                <li>
                  <span className="fp-step-kind">Reaches</span>
                  <span className="fp-outcomes">
                    {(path.outcomes?.length ? path.outcomes : ['Nothing beyond the job']).map(o => <span key={o}>{o}</span>)}
                  </span>
                </li>
              </ol>
              {(path.secrets?.length > 0 || path.write_scopes?.length > 0) && (
                <dl className="fp-reach">
                  {path.secrets?.length > 0 && (<><dt>Secrets in reach</dt><dd>{path.secrets.map(s => <code key={s}>{s}</code>)}</dd></>)}
                  {path.write_scopes?.length > 0 && (<><dt>Token can write</dt><dd>{path.write_scopes.map(s => <code key={s}>{s}</code>)}</dd></>)}
                </dl>
              )}
            </Section>
          )}

          {issue.gates?.length > 0 && (
            <Section title="Gates in front of the job" index={section++}>
              <ul className="fp-gates">
                {issue.gates.map((g, i) => (
                  <li key={i} className={`is-${g.strength}`}>
                    <span className="fp-gate-strength">{g.strength === 'none' ? 'Not a gate' : `${g.strength} gate`}</span>
                    <code>{g.condition}</code>
                    <span className="fp-gate-note">{g.note}</span>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          <Section title="Why it matters" index={section++}>
            {state === 'loading' ? <Skeleton /> : (
              <p className="fp-prose"><Prose text={detail?.description || issue.message} /></p>
            )}
          </Section>

          {evidence.length > 0 && (
            <Section title="Evidence" index={section++}>
              <dl className="fp-evidence">
                {evidence.map(([k, v]) => (
                  <React.Fragment key={k}>
                    <dt>{k.replace(/_/g, ' ')}</dt>
                    <dd>{typeof v === 'object' ? (Array.isArray(v) ? v.join(', ') : JSON.stringify(v)) : String(v)}</dd>
                  </React.Fragment>
                ))}
              </dl>
            </Section>
          )}

          {poc && (
            <Section title="Proof of concept" index={section++}
              aside={<span className="fp-hint">Harmless canary. Only test repositories you are authorised to.</span>}>
              <dl className="fp-poc">
                <dt>Vector</dt><dd>{poc.vector}</dd>
                <dt>Steps</dt><dd>{poc.steps}</dd>
                <dt>Expect</dt><dd>{poc.expect}</dd>
              </dl>
              <CodeBlock language="payload" text={poc.payload} />
            </Section>
          )}

          <Section title="Fix" index={section++}>
            <p className="fp-prose"><Prose text={String(issue.recommendation || '').replace(/\s*See: https?:\/\/\S+$/, '')} /></p>
            {state === 'loading' && <Skeleton />}
            {detail?.fix && <CodeBlock language={detail.fix.language} text={detail.fix.text} />}
          </Section>

          {detail?.references?.length > 0 && (
            <Section title="References" index={section++}>
              <ul className="fp-refs">
                {detail.references.map(r => (
                  <li key={r.url}>
                    <a href={r.url} target="_blank" rel="noopener noreferrer">
                      <span className="fp-ref-id">{r.id === 'reference' ? 'Ref' : r.id}</span>
                      <span>{r.title}</span>
                    </a>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {state === 'error' && (
            <p className="fp-error" role="alert">Could not load the proof of concept, fix and references for this finding.</p>
          )}
        </div>

        <ReviewRail issue={issue} detail={detail} onSelectRelated={onSelectFingerprint} />
      </div>
    </article>
  )
}

export { CodeBlock }
export default FindingPage

import React, { useEffect, useMemo, useState } from 'react'
import { useDismissals } from '../dismissals'
import { rating, score, splitSource } from '../exploitPaths'
import { CodeBlock } from './FindingPage'
import './PathFixView.css'

// Fix view: pick a path, and its finding's workflow file is shown with the
// lines it involves highlighted (trigger, condition, flagged line, permissions,
// secrets), next to the fix from the check's docs page. Lines far from any
// highlight are folded so the file reads at a glance.
const ROLES = ['trigger', 'condition', 'finding', 'permissions', 'secret']
const ROLE_LABEL = { trigger: 'Trigger', condition: 'Condition', finding: 'Flagged line', permissions: 'Permissions', secret: 'Secret' }
const AROUND = 2

const findingKey = (f) => f.fingerprint || `${f.nodeId}|${f.type}|${f.message}`

function useFindingDetail(analysisId, fingerprint) {
  const [state, setState] = useState({ status: 'idle', data: null })
  useEffect(() => {
    if (!analysisId || !fingerprint) {
      setState({ status: 'idle', data: null })
      return undefined
    }
    const controller = new AbortController()
    setState({ status: 'loading', data: null })
    fetch(`/api/analyses/${analysisId}/findings/${encodeURIComponent(fingerprint)}`, { signal: controller.signal })
      .then(r => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(data => setState({ status: 'ready', data }))
      .catch(err => { if (err.name !== 'AbortError') setState({ status: 'error', data: null }) })
    return () => controller.abort()
  }, [analysisId, fingerprint])
  return state
}

// Visible line ranges: every involved line with a little context; the rest folds.
function segments(total, involved, expanded) {
  const show = new Set()
  for (const { line } of involved) {
    for (let n = Math.max(1, line - AROUND); n <= Math.min(total, line + AROUND); n++) show.add(n)
  }
  const out = []
  let n = 1
  while (n <= total) {
    if (show.has(n) || expanded.has(n)) {
      const start = n
      while (n <= total && (show.has(n) || expanded.has(n))) n++
      out.push({ kind: 'lines', start, end: n - 1 })
    } else {
      const start = n
      while (n <= total && !show.has(n) && !expanded.has(n)) n++
      out.push({ kind: 'fold', start, end: n - 1 })
    }
  }
  return out
}

function SourceView({ source, involved, file }) {
  const [expanded, setExpanded] = useState(() => new Set())
  const lines = useMemo(() => source.split('\n'), [source])
  const roleOf = useMemo(() => new Map(involved.map(i => [i.line, i.role])), [involved])
  const present = ROLES.filter(r => involved.some(i => i.role === r))
  const parts = segments(lines.length, involved, expanded)

  const unfold = (start, end) => setExpanded(prev => {
    const next = new Set(prev)
    for (let n = start; n <= end; n++) next.add(n)
    return next
  })

  return (
    <figure className="pf-source">
      <figcaption className="pf-source-bar">
        <code>{file}</code>
        <span className="pf-legend">
          {present.map(r => <span key={r} className={`pf-key role-${r}`}>{ROLE_LABEL[r]}</span>)}
        </span>
      </figcaption>
      <div className="pf-code" role="table" aria-label={`${file} with involved lines highlighted`}>
        {parts.map(part => part.kind === 'fold' ? (
          <button key={`f${part.start}`} type="button" className="pf-fold" onClick={() => unfold(part.start, part.end)}>
            {part.end - part.start + 1} unchanged line{part.end === part.start ? '' : 's'}
          </button>
        ) : (
          Array.from({ length: part.end - part.start + 1 }, (_, i) => {
            const n = part.start + i
            const role = roleOf.get(n)
            return (
              <div key={n} className={`pf-line ${role ? `role-${role}` : ''}`} role="row">
                <span className="pf-num" role="cell">{n}</span>
                <span className="pf-tag" role="cell">{role ? ROLE_LABEL[role] : ''}</span>
                <span className="pf-text" role="cell">{lines[n - 1] || ' '}</span>
              </div>
            )
          })
        ))}
      </div>
    </figure>
  )
}

function FixDetail({ finding, onIssueSelect }) {
  const { analysisId } = useDismissals()
  const { status, data } = useFindingDetail(analysisId, finding?.fingerprint)
  if (!finding) return null
  const recommendation = String(finding.recommendation || '').replace(/\s*See: https?:\/\/\S+$/, '')

  return (
    <div className="pf-detail" key={findingKey(finding)}>
      <div className="pf-columns">
        <section className="pf-col" aria-label="Workflow file">
          <h3 className="pf-heading">In the workflow</h3>
          {status === 'loading' && <div className="pf-skeleton" aria-hidden="true"><span /><span /><span /></div>}
          {status === 'error' && <p className="pf-muted">Could not load this finding's details.</p>}
          {status === 'ready' && (data.source ? (
            <SourceView source={data.source} involved={data.involved || []} file={data.file || finding.nodeLabel} />
          ) : (
            <p className="pf-muted">
              This finding is on {finding.nodeLabel || 'a dependency'}, not on a workflow file in this analysis, so there are
              no lines to show. Re-run the audit if this is an older analysis; newer ones keep each workflow's source.
            </p>
          ))}
          {status === 'idle' && <p className="pf-muted">Workflow lines are available for saved repository and action audits.</p>}
        </section>

        <section className="pf-col" aria-label="Fix">
          <h3 className="pf-heading">Fix</h3>
          <p className="pf-reco">{recommendation}</p>
          {data?.fix && <CodeBlock language={data.fix.language} text={data.fix.text} />}
          <button type="button" className="pf-open" onClick={() => onIssueSelect?.(finding)}>
            Open finding
            <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path d="M3 8h10m0 0L9 4m4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </section>
      </div>
    </div>
  )
}

function PathFixView({ paths, onIssueSelect }) {
  const [pathId, setPathId] = useState(paths[0]?.id || null)
  const [findingId, setFindingId] = useState(null)
  const path = paths.find(p => p.id === pathId) || paths[0]
  const finding = path?.findings.find(f => findingKey(f) === findingId) || path?.findings[0]

  useEffect(() => {
    if (!paths.some(p => p.id === pathId)) setPathId(paths[0]?.id || null)
  }, [paths, pathId])

  if (!path) return null
  const [entry] = splitSource(path.source)

  return (
    <div className="pf">
      <nav className="pf-paths" aria-label="Paths">
        <ol>
          {paths.map(p => (
            <li key={p.id}>
              <button
                type="button"
                className={p.id === path.id ? 'active' : ''}
                aria-current={p.id === path.id}
                onClick={() => { setPathId(p.id); setFindingId(null) }}
              >
                <span className={`pf-score rating-${rating(p.maxCvss)}`}>{score(p.maxCvss)}</span>
                <span className="pf-path-text">
                  <span className="pf-path-sink">{p.sink}</span>
                  <span className="pf-path-entry">{splitSource(p.source)[0]} · {p.findings.length}</span>
                </span>
              </button>
            </li>
          ))}
        </ol>
      </nav>

      <div className="pf-main">
        <header className="pf-head">
          <span className="pf-eyebrow">{entry}</span>
          <h2>{path.sink}</h2>
          {path.findings.length > 1 && (
            <div className="pf-switch" role="tablist" aria-label="Findings on this path">
              {path.findings.map(f => (
                <button
                  key={findingKey(f)}
                  type="button"
                  role="tab"
                  aria-selected={findingKey(f) === findingKey(finding)}
                  className={findingKey(f) === findingKey(finding) ? 'active' : ''}
                  onClick={() => setFindingId(findingKey(f))}
                >
                  <span className={`pf-dot rating-${rating(f.cvss?.score || 0)}`} aria-hidden="true" />
                  {f.nodeLabel}{f.job ? ` · ${f.job}` : ''}{f.line_number ? ` · L${f.line_number}` : ''}
                </button>
              ))}
            </div>
          )}
        </header>
        <FixDetail finding={finding} onIssueSelect={onIssueSelect} />
      </div>
    </div>
  )
}

export default PathFixView

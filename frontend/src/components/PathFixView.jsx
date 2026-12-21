import React, { useEffect, useMemo, useState } from 'react'
import { useDismissals } from '../dismissals'
import { rating, score, splitSource } from '../exploitPaths'
import { CodeBlock } from './FindingPage'
import './PathFixView.css'

// Fix view: pick a path, then read one finding top to bottom: what was
// flagged, the workflow file with the lines it involves highlighted and a note
// on why each matters, the change to make (applied to this file when actsense
// can work it out), and any other workflow the finding depends on (the one
// that triggers it, its callers, or the workflows using an action).
const ROLES = ['trigger', 'condition', 'finding', 'permissions', 'secret', 'link', 'artifact']
const ROLE_LABEL = {
  trigger: 'Trigger', condition: 'Condition', finding: 'Flagged line', permissions: 'Permissions',
  secret: 'Secret', link: 'Link', artifact: 'Artifact',
}
const AROUND = 2
// Files that lead into the finding's file come before it; files it calls come after.
const UPSTREAM = new Set(['Triggered by', 'Called by', 'Used by'])
const CONNECTOR = { 'Triggered by': 'then runs', 'Called by': 'calls', 'Used by': 'uses the action in', Calls: 'calls' }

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

// Rows to show: involved and changed rows with a little context; the rest folds.
function visibleRows(rows, involvedByLine, expanded) {
  const keep = new Set()
  rows.forEach((row, i) => {
    if (row.kind !== 'same' || involvedByLine.has(row.old)) {
      for (let k = Math.max(0, i - AROUND); k <= Math.min(rows.length - 1, i + AROUND); k++) keep.add(k)
    }
  })
  const parts = []
  let i = 0
  while (i < rows.length) {
    const shown = keep.has(i) || expanded.has(i)
    const start = i
    while (i < rows.length && (keep.has(i) || expanded.has(i)) === shown) i++
    parts.push({ kind: shown ? 'rows' : 'fold', start, end: i - 1 })
  }
  return parts
}

function AnnotatedFile({ file, relation, summary, rows, involved, fixSummary }) {
  const [expanded, setExpanded] = useState(() => new Set())
  const involvedByLine = useMemo(() => new Map(involved.map(i => [i.line, i])), [involved])
  const parts = visibleRows(rows, involvedByLine, expanded)
  const roles = ROLES.filter(r => involved.some(i => i.role === r))
  const hasChanges = rows.some(r => r.kind !== 'same')

  const unfold = (start, end) => setExpanded(prev => {
    const next = new Set(prev)
    for (let k = start; k <= end; k++) next.add(k)
    return next
  })

  return (
    <figure className="pf-source">
      <figcaption className="pf-source-bar">
        <span className="pf-file">
          {relation && <span className="pf-relation">{relation}</span>}
          <code>{file}</code>
        </span>
        <span className="pf-legend">
          {roles.map(r => <span key={r} className={`pf-key role-${r}`}>{ROLE_LABEL[r]}</span>)}
          {hasChanges && <span className="pf-key pf-key-del">Remove</span>}
          {hasChanges && <span className="pf-key pf-key-add">Add</span>}
        </span>
      </figcaption>
      {summary && <p className="pf-file-summary">{summary}</p>}
      {fixSummary && <p className="pf-file-summary pf-fix-summary"><strong>Suggested change.</strong> {fixSummary}</p>}
      <div className="pf-code" role="table" aria-label={`${file}, annotated`}>
        {parts.map(part => part.kind === 'fold' ? (
          <button key={`f${part.start}`} type="button" className="pf-fold" onClick={() => unfold(part.start, part.end)}>
            {part.end - part.start + 1} more line{part.end === part.start ? '' : 's'}
          </button>
        ) : rows.slice(part.start, part.end + 1).map((row, offset) => {
          const index = part.start + offset
          const mark = row.kind === 'same' ? involvedByLine.get(row.old) : null
          const roleClass = mark ? `role-${mark.role}` : ''
          return (
            <React.Fragment key={index}>
              <div className={`pf-line is-${row.kind} ${roleClass}`} role="row">
                <span className="pf-num" role="cell">{row.kind === 'add' ? '+' : row.old}</span>
                <span className="pf-tag" role="cell">
                  {mark ? mark.label : row.kind === 'add' ? 'Add' : row.kind === 'del' ? 'Remove' : ''}
                </span>
                <span className="pf-text" role="cell">{row.text || ' '}</span>
              </div>
              {mark?.note && (
                <div className={`pf-note ${roleClass}`} role="note">{mark.note}</div>
              )}
            </React.Fragment>
          )
        }))}
      </div>
    </figure>
  )
}

const rowsFor = (source) => String(source || '').split('\n').map((text, i) => ({ kind: 'same', old: i + 1, text }))

function FixDetail({ finding, onIssueSelect }) {
  const { analysisId } = useDismissals()
  const { status, data } = useFindingDetail(analysisId, finding?.fingerprint)
  if (!finding) return null
  const recommendation = String(finding.recommendation || '').replace(/\s*See: https?:\/\/\S+$/, '')
  const chain = data?.chain || []
  const upstream = chain.filter(c => UPSTREAM.has(c.relation))
  const downstream = chain.filter(c => !UPSTREAM.has(c.relation))
  const connector = (relation) => (
    <div className="pf-connector" aria-hidden="true">
      <svg width="12" height="18" viewBox="0 0 12 18" fill="none"><path d="M6 1v15m0 0-4-4m4 4 4-4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" /></svg>
      <span>{CONNECTOR[relation] || relation}</span>
    </div>
  )

  return (
    <div className="pf-detail" key={findingKey(finding)}>
      <section className="pf-flagged" aria-label="What was flagged">
        <p>{finding.message}</p>
        <button type="button" className="pf-open" onClick={() => onIssueSelect?.(finding)}>
          Open finding
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <path d="M3 8h10m0 0L9 4m4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </button>
      </section>

      {status === 'loading' && <div className="pf-skeleton" aria-hidden="true"><span /><span /><span /></div>}
      {status === 'error' && <p className="pf-muted">Could not load this finding's details.</p>}
      {status === 'idle' && <p className="pf-muted">Workflow lines are available for saved repository and action audits.</p>}

      {status === 'ready' && (
        <div className="pf-chain">
          {upstream.map(entry => (
            <React.Fragment key={`${entry.relation}-${entry.file}`}>
              <AnnotatedFile file={entry.file} relation={entry.relation} summary={entry.summary}
                rows={rowsFor(entry.source)} involved={entry.involved || []} />
              {connector(entry.relation)}
            </React.Fragment>
          ))}

          {data.source ? (
            <AnnotatedFile
              file={data.file || finding.nodeLabel}
              relation={chain.length ? 'Finding' : null}
              rows={data.file_fix?.rows || rowsFor(data.source)}
              involved={data.involved || []}
              fixSummary={data.file_fix?.summary}
            />
          ) : (
            <p className="pf-muted">
              {chain.length
                ? `This finding is on ${finding.nodeLabel || 'a dependency'}; the workflows above are where it is used.`
                : `This finding is on ${finding.nodeLabel || 'a dependency'}, not on a workflow file in this analysis. Re-run the audit if this is an older analysis; newer ones keep each workflow's source.`}
            </p>
          )}

          {downstream.map(entry => (
            <React.Fragment key={`${entry.relation}-${entry.file}`}>
              {connector(entry.relation)}
              <AnnotatedFile file={entry.file} relation={entry.relation} summary={entry.summary}
                rows={rowsFor(entry.source)} involved={entry.involved || []} />
            </React.Fragment>
          ))}

          {!data.file_fix && (
            <section className="pf-docs-fix" aria-label="Fix">
              <h3 className="pf-heading">How to fix it</h3>
              <p className="pf-reco">{recommendation}</p>
              {data.fix && (
                <>
                  <p className="pf-muted pf-example-note">Example from the docs, not this file:</p>
                  <CodeBlock language={data.fix.language} text={data.fix.text} />
                </>
              )}
            </section>
          )}
        </div>
      )}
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

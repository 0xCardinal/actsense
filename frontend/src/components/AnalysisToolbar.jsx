import React, { useState } from 'react'
import './AnalysisToolbar.css'

const EXPORTS = [
  { format: 'sarif', label: 'SARIF 2.1.0', hint: 'GitHub code scanning, GitLab SAST, DefectDojo' },
  { format: 'csv', label: 'CSV', hint: 'Spreadsheet of every finding' },
  { format: 'llm', label: 'LLM triage JSON', hint: 'Compact input for a triage agent' },
  { format: 'verdicts', label: 'Verdict database', hint: 'Every finding with its review state' },
  { format: 'report', label: 'Markdown report', hint: 'PoCs, fixes and references, worst first' },
]

// Exports, scan-to-scan drift, re-check against HEAD and the live / archived switch.
function AnalysisToolbar({ meta, viewMode, onViewModeChange, onRecheck, rechecking }) {
  const [open, setOpen] = useState(false)
  if (!meta?.id) return null
  const drift = meta.drift
  const counts = drift?.against ? drift.counts : null
  const archivedCount = meta.archived?.length || 0

  const href = (format) => format === 'report'
    ? `/api/analyses/${meta.id}/report`
    : `/api/analyses/${meta.id}/export?format=${format}`

  return (
    <section className="analysis-toolbar" aria-label="Scan tools">
      {counts && (
        <div className="drift-summary" title={`Compared with the scan of ${new Date(drift.against_timestamp).toLocaleString()}`}>
          <span className="drift-title">Since last scan</span>
          <span className="drift-chip drift-new">{counts.new} new</span>
          <span className="drift-chip drift-fixed">{counts.fixed} resolved</span>
          {counts.severity_changed > 0 && <span className="drift-chip drift-changed">{counts.severity_changed} re-rated</span>}
          <span className="drift-chip">{counts.persistent} unchanged</span>
        </div>
      )}

      <div className="toolbar-row" role="tablist" aria-label="Findings">
        <button type="button" role="tab" aria-selected={viewMode !== 'archived'}
          className={`toolbar-tab ${viewMode !== 'archived' ? 'active' : ''}`}
          onClick={() => viewMode === 'archived' && onViewModeChange('graph')}>
          Live
        </button>
        <button type="button" role="tab" aria-selected={viewMode === 'archived'}
          className={`toolbar-tab ${viewMode === 'archived' ? 'active' : ''}`}
          onClick={() => onViewModeChange('archived')}
          title="Findings fixed or deleted since earlier scans">
          Archived{archivedCount ? ` (${archivedCount})` : ''}
        </button>
      </div>

      <div className="toolbar-row">
        {meta.target && (
          <button type="button" className="toolbar-btn" onClick={onRecheck} disabled={rechecking}
            title={meta.isLocal
              ? 'Read the folder again and archive what has been fixed'
              : 'Re-audit at the current HEAD and archive what has been fixed'}>
            {rechecking ? 'Re-checking…' : meta.isLocal ? 'Re-check folder' : 'Re-check HEAD'}
          </button>
        )}
        <div className="export-menu">
          <button type="button" className="toolbar-btn" aria-expanded={open} aria-haspopup="menu" onClick={() => setOpen(v => !v)}>
            Export ▾
          </button>
          {open && (
            <ul className="export-list" role="menu" onMouseLeave={() => setOpen(false)}>
              {EXPORTS.map(item => (
                <li key={item.format} role="none">
                  <a role="menuitem" href={href(item.format)} download onClick={() => setOpen(false)}>
                    <strong>{item.label}</strong>
                    <span>{item.hint}</span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  )
}

export default AnalysisToolbar

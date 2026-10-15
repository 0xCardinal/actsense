import React, { useMemo, useState } from 'react'
import { isDismissed, parseFindingQuery, useDismissals, verdictOf } from '../dismissals'
import './IssuesTable.css'

function IssuesTable({ graphData, filter, onNodeSelect, onIssueSelect }) {
  const [showDismissed, setShowDismissed] = useState(false)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState(() => new Set())
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkError, setBulkError] = useState(null)
  const { canReview, setVerdict } = useDismissals()

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical':
        return '#dc2626'
      case 'high':
        return '#ea580c'
      case 'medium':
        return '#ca8a04'
      case 'low':
        return '#6b7280'
      default:
        return '#16a34a'
    }
  }

  // Collect all issues from all nodes
  const allIssues = useMemo(() => {
    if (!graphData?.nodes) return []
    
    const issues = []
    
    graphData.nodes.forEach(node => {
      const nodeIssues = node.issues || []
      nodeIssues.forEach(issue => {
        issues.push({
          ...issue,
          nodeId: node.id,
          nodeLabel: node.label,
          nodeType: node.type,
        })
      })
    })
    
    // The backend mirrors a finding onto the package / image node it is
    // about, so the graph is navigable. List those once: drop a finding on a
    // package or image node when the identical finding exists on its source
    // node. Identical findings on two workflows are distinct and both kept.
    const MIRROR_TYPES = new Set(['package', 'image', 'container_image', 'docker_image'])
    const keyOf = ({ nodeId, nodeLabel, nodeType, ...finding }) => JSON.stringify(finding)
    const sourceKeys = new Set(issues.filter(i => !MIRROR_TYPES.has(i.nodeType)).map(keyOf))
    // A rule can report the same finding twice on one node; the backend
    // counts it once (by fingerprint), so list it once.
    const seen = new Set()
    const unique = issues.filter(i => {
      if (MIRROR_TYPES.has(i.nodeType) && sourceKeys.has(keyOf(i))) return false
      if (!i.fingerprint) return true
      const key = `${i.nodeId}|${i.fingerprint}`
      if (seen.has(key)) return false
      seen.add(key)
      return true
    })
    const rank = { critical: 0, high: 1, medium: 2, low: 3 }
    unique.sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9)
      || (b.cvss?.score || 0) - (a.cvss?.score || 0)
      || String(a.type).localeCompare(String(b.type)))
    issues.length = 0
    issues.push(...unique)

    // Apply filter if present
    if (filter?.type === 'severity' && filter.severity) {
      return issues.filter(issue => issue.severity === filter.severity)
    }
    return issues
  }, [graphData, filter])

  const dismissedCount = allIssues.filter(isDismissed).length
  // Verdict words ("false positive", "verdict:tp", "unreviewed", "drift:new",
  // "gated") filter by review state; the rest matches type, node and message.
  const [matchesTokens, text] = parseFindingQuery(query)
  const needle = text.toLowerCase()
  const shownIssues = (showDismissed ? allIssues : allIssues.filter(issue => !isDismissed(issue)))
    .filter(issue => matchesTokens(issue))
    .filter(issue => !needle || [issue.type, issue.nodeLabel, issue.nodeId, issue.message, issue.job, issue.verdict?.note]
      .some(value => String(value || '').toLowerCase().includes(needle)))
  const activeCount = allIssues.length - dismissedCount
  const selectable = shownIssues.filter(issue => issue.fingerprint)
  const selectedShown = selectable.filter(issue => selected.has(issue.fingerprint))

  const toggle = (fingerprint) => setSelected(prev => {
    const next = new Set(prev)
    next.has(fingerprint) ? next.delete(fingerprint) : next.add(fingerprint)
    return next
  })

  const applyVerdict = async (verdict) => {
    setBulkBusy(true)
    setBulkError(null)
    try {
      await setVerdict([...new Set(selectedShown.map(issue => issue.fingerprint))], verdict, '')
      setSelected(new Set())
    } catch (err) {
      setBulkError(err.message)
    } finally {
      setBulkBusy(false)
    }
  }

  const handleRowClick = (issue) => {
    if (onIssueSelect) {
      onIssueSelect(issue)
      return
    }

    // Find the node for this issue
    const node = graphData.nodes.find(n => n.id === issue.nodeId)
    if (node && onNodeSelect) {
      onNodeSelect({
        id: node.id,
        data: {
          nodeLabel: node.label,
          type: node.type,
          issues: node.issues || [],
          nodeType: node.type,
          originalId: node.id,
        }
      })
    }
  }

  return (
    <div className="issues-table-container">
      <div className="issues-table-header">
        <h2>Security Issues</h2>
        <div className="issues-table-meta">
          {dismissedCount > 0 && (
            <label className="show-dismissed">
              <input
                type="checkbox"
                checked={showDismissed}
                onChange={(event) => setShowDismissed(event.target.checked)}
              />
              Show {dismissedCount} dismissed
            </label>
          )}
          <div className="issues-count">{activeCount} issue{activeCount !== 1 ? 's' : ''}</div>
        </div>
      </div>

      <div className="issues-tools">
        <input
          type="search"
          className="issues-search"
          placeholder='Filter: text, "false positive", verdict:tp, unreviewed, drift:new, gated'
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          aria-label="Filter findings"
        />
        {canReview && selectedShown.length > 0 && (
          <div className="bulk-bar" role="group" aria-label="Bulk verdict">
            <span>{selectedShown.length} selected</span>
            <button type="button" disabled={bulkBusy} onClick={() => applyVerdict('true_positive')}>True positive</button>
            <button type="button" disabled={bulkBusy} onClick={() => applyVerdict('false_positive')}>False positive</button>
            <button type="button" disabled={bulkBusy} onClick={() => applyVerdict(null)}>Clear verdict</button>
            {bulkError && <span className="bulk-error" role="alert">{bulkError}</span>}
          </div>
        )}
      </div>
      
      {shownIssues.length === 0 ? (
        <div className="issues-empty">
          <p>
            {dismissedCount > 0 && !showDismissed
              ? `No open issues${filter ? ' matching the current filter' : ''}. ${dismissedCount} dismissed.`
              : `No issues found${filter ? ' matching the current filter' : ''}`}
          </p>
        </div>
      ) : (
        <div className="issues-table-wrapper">
          <table className="issues-table">
            <thead>
              <tr>
                {canReview && (
                  <th className="select-cell">
                    <input
                      type="checkbox"
                      aria-label="Select all shown findings"
                      checked={selectable.length > 0 && selectedShown.length === selectable.length}
                      onChange={(event) => setSelected(event.target.checked
                        ? new Set(selectable.map(issue => issue.fingerprint)) : new Set())}
                    />
                  </th>
                )}
                <th>Severity</th>
                <th>CVSS</th>
                <th>Type</th>
                <th>Node</th>
                <th>Message</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {shownIssues.map((issue, index) => (
                <tr 
                  key={issue.fingerprint ? `${issue.nodeId}-${issue.fingerprint}` : `${issue.nodeId}-${index}`}
                  onClick={() => handleRowClick(issue)}
                  className={`issues-table-row ${isDismissed(issue) ? 'is-dismissed' : ''}`}
                >
                  {canReview && (
                    <td className="select-cell" onClick={(event) => event.stopPropagation()}>
                      {issue.fingerprint && (
                        <input
                          type="checkbox"
                          aria-label={`Select ${issue.type}`}
                          checked={selected.has(issue.fingerprint)}
                          onChange={() => toggle(issue.fingerprint)}
                        />
                      )}
                    </td>
                  )}
                  <td>
                    <span 
                      className="severity-badge"
                      style={{ backgroundColor: getSeverityColor(issue.severity) }}
                    >
                      {issue.severity?.toUpperCase() || 'UNKNOWN'}
                    </span>
                    {issue.original_severity && (
                      <span className="gated-mark" title={`Rule severity ${issue.original_severity}, lowered by a gate`}>gated</span>
                    )}
                  </td>
                  <td className="cvss-cell" title={issue.cvss?.vector}>
                    {issue.cvss ? Number(issue.cvss.score).toFixed(1) : '–'}
                  </td>
                  <td>
                    <span className="issue-type-cell">{issue.type || 'Unknown'}</span>
                    {issue.drift === 'new' && <span className="finding-chip finding-chip-new">New</span>}
                    {issue.drift === 'severity_changed' && <span className="finding-chip finding-chip-changed">Re-rated</span>}
                    {verdictOf(issue) && (
                      <span className={`finding-chip finding-chip-${verdictOf(issue)}`} title={issue.verdict.note || undefined}>
                        {verdictOf(issue) === 'true_positive' ? 'TP' : 'FP'}
                      </span>
                    )}
                    {issue.ai_validation && (
                      <span className="finding-chip" title={issue.ai_validation.reasoning}>AI: {issue.ai_validation.verdict.replace('_', ' ')}</span>
                    )}
                    {isDismissed(issue) && (
                      <span className="dismissed-chip" title={issue.dismissed.reason || undefined}>Dismissed</span>
                    )}
                  </td>
                  <td>
                    <div className="node-cell">
                      <span className="node-label">{issue.nodeLabel || issue.nodeId}</span>
                      <span className="node-type">{issue.nodeType}</span>
                    </div>
                  </td>
                  <td>
                    <div className="message-cell">{issue.message || 'No message'}</div>
                  </td>
                  <td>
                    {issue.action && (
                      <code className="action-cell">{issue.action}</code>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

export default IssuesTable


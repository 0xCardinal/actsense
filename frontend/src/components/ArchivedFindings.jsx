import React from 'react'
import './IssuesTable.css'

// Findings from earlier scans that are gone now: fixed (the file is still
// there) or deleted (the file or component is gone).
function ArchivedFindings({ archived }) {
  const rows = archived || []
  return (
    <div className="issues-table-container">
      <div className="issues-table-header">
        <h2>Archived findings</h2>
        <div className="issues-count">{rows.length} archived</div>
      </div>
      {rows.length === 0 ? (
        <div className="issues-empty">
          <p>Nothing archived yet. Findings that disappear in a later scan or a re-check of HEAD are listed here.</p>
        </div>
      ) : (
        <div className="issues-table-wrapper">
          <table className="issues-table">
            <thead>
              <tr>
                <th>Status</th>
                <th>Severity</th>
                <th>Type</th>
                <th>Where</th>
                <th>Message</th>
                <th>Archived</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(item => (
                <tr key={item.fingerprint} className="issues-table-row">
                  <td><span className={`archived-status archived-${item.status}`}>{item.status}</span></td>
                  <td>
                    <span className="severity-badge" style={{ backgroundColor: `var(--sev-${item.severity || 'low'})` }}>
                      {String(item.severity || '').toUpperCase()}
                    </span>
                  </td>
                  <td><span className="issue-type-cell">{item.type}</span></td>
                  <td>
                    <div className="node-cell">
                      <span className="node-label">{item.file || item.node}</span>
                      {item.line_number && <span className="node-type">line {item.line_number}</span>}
                    </div>
                  </td>
                  <td><div className="message-cell">{item.message}</div></td>
                  <td>{item.archived_at ? new Date(item.archived_at).toLocaleDateString() : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

export default ArchivedFindings

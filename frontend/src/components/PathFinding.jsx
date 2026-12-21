import React from 'react'
import { verdictOf } from '../dismissals'
import { score } from '../exploitPaths'

// One finding on an attack path; opens the finding's page.
function PathFinding({ finding, onSelect }) {
  const verdict = verdictOf(finding)
  return (
    <li>
      <button type="button" className="xp-finding" onClick={() => onSelect?.(finding)}>
        <span className={`xp-dot sev-${finding.severity}`} aria-hidden="true" />
        <span className="xp-finding-main">
          <span className="xp-finding-type">{finding.type}</span>
          <span className="xp-finding-where">
            {finding.nodeLabel}
            {finding.job ? ` · ${finding.job}` : ''}
            {finding.line_number ? ` · line ${finding.line_number}` : ''}
          </span>
        </span>
        <span className="xp-finding-tags">
          {finding.original_severity && <span className="xp-tag xp-tag-gated">gated</span>}
          {finding.drift === 'new' && <span className="xp-tag xp-tag-new">new</span>}
          {verdict && <span className={`xp-tag xp-tag-${verdict}`}>{verdict === 'true_positive' ? 'TP' : 'FP'}</span>}
        </span>
        <span className="xp-finding-score">{score(finding.cvss?.score)}</span>
      </button>
    </li>
  )
}

export default PathFinding

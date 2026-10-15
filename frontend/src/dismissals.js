import { createContext, useContext } from 'react'

// Dismiss / restore for the analysis on screen. `canDismiss` is false where
// there is nothing to remember a dismissal against (inline YAML audits, share
// links).
//
// The same context carries the rest of triage for that analysis: verdicts
// (true / false positive, `canReview`), AI validation, and `findIssue`, which
// returns the finding as it now reads so an open modal shows a verdict made
// from it without closing.
export const DismissalContext = createContext({
  canDismiss: false,
  dismiss: async () => {},
  restore: async () => {},
  analysisId: null,
  canReview: false,
  setVerdict: async () => {},
  validate: async () => {},
  findIssue: () => null,
})

export const useDismissals = () => useContext(DismissalContext)

export const isDismissed = (issue) => Boolean(issue?.dismissed)

// The graph with dismissed findings taken out, for every view but the
// findings table (which can show them on request).
export function withoutDismissed(graphData) {
  if (!graphData?.nodes) return graphData
  const active = (issues) => (issues || []).filter(issue => !isDismissed(issue))
  return {
    ...graphData,
    nodes: graphData.nodes.map(node => ({ ...node, issues: active(node.issues) })),
    issues: Object.fromEntries(
      Object.entries(graphData.issues || {}).map(([nodeId, issues]) => [nodeId, active(issues)])
    ),
  }
}

export const verdictOf = (issue) => issue?.verdict?.verdict || null

// Free-text search over findings that also understands verdict words:
// "true positive", "false positive", "verdict:tp", "verdict:fp", "unreviewed",
// plus "drift:new" / "new" and "gated". Returns [predicate, remaining text].
const VERDICT_TOKENS = [
  [/\bverdict:tp\b|\btrue[ _-]?positive\b|\btp\b/i, (i) => verdictOf(i) === 'true_positive'],
  [/\bverdict:fp\b|\bfalse[ _-]?positive\b|\bfp\b/i, (i) => verdictOf(i) === 'false_positive'],
  [/\bverdict:none\b|\bunreviewed\b/i, (i) => !verdictOf(i)],
  [/\bdrift:new\b/i, (i) => i?.drift === 'new'],
  [/\bdrift:changed\b/i, (i) => i?.drift === 'severity_changed'],
  [/\bgated\b/i, (i) => Boolean(i?.original_severity)],
  [/\bai:fp\b/i, (i) => i?.ai_validation?.verdict === 'false_positive'],
  [/\bai:confirmed\b/i, (i) => i?.ai_validation?.verdict === 'confirmed'],
]

export function parseFindingQuery(query) {
  let rest = String(query || '')
  const predicates = []
  for (const [pattern, predicate] of VERDICT_TOKENS) {
    if (pattern.test(rest)) {
      predicates.push(predicate)
      rest = rest.replace(pattern, ' ')
    }
  }
  return [(issue) => predicates.every(p => p(issue)), rest.replace(/\s+/g, ' ').trim()]
}

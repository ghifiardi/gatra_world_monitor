// These inputs come from trusted exporter records, never request headers or user agents.
const signals = {
  agent_invocation: 'Workload identity linked to an agent trace',
  edr_execution: 'Endpoint execution record',
  tool_audit: 'Tool audit record',
  forensic_review: 'Reviewed forensic evidence',
  human_operation: 'Operator activity corroborated by review',
  policy_denial: 'Agent action denied by policy',
  unauthorized_access: 'Unauthorized access verified by incident review',
  approved_test: 'Approved testing scope verified',
};
const cities = new Set(['Medan', 'Jakarta', 'Surabaya', 'Balikpapan', 'Makassar', 'Manado', 'Ambon', 'Jayapura', 'Batam']);

export function assessActivity(event, burst) {
  const findings = Array.isArray(event.findings) ? event.findings : [];
  const observations = [];
  const toolEvidence = new Map();
  const types = new Set();
  for (const item of findings.slice(0, 30)) {
    if (!item || typeof item.type !== 'string' || !Object.hasOwn(signals, item.type) ||
        typeof item.reference !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(item.reference)) continue;
    const artex = typeof item.tool === 'string' && item.tool.trim().toUpperCase() === 'ARTEX' &&
      ['agent_invocation', 'edr_execution', 'tool_audit', 'forensic_review'].includes(item.type);
    types.add(item.type);
    if (artex) toolEvidence.set(item.type, item.reference);
    observations.push({
      activity: artex ? 'ARTEX' : item.type === 'agent_invocation' ? 'AI agent' :
        item.type === 'human_operation' ? 'Human-operated' : 'Review',
      detail: signals[item.type], reference: item.reference,
    });
  }
  const categories = [];
  if (burst) categories.push('Bot-like');
  if (types.has('human_operation')) categories.push('Human-operated');
  if (types.has('agent_invocation') || toolEvidence.size) categories.push('AI agent');
  if (toolEvidence.size) categories.push('ARTEX');
  const confidence = toolEvidence.has('forensic_review') ? 'Confirmed' :
    new Set(toolEvidence.values()).size >= 2 ? 'Probable' : 'Suspected';
  const disposition = types.has('unauthorized_access') ? 'Unauthorized access' :
    types.has('policy_denial') ? 'Policy denial' :
    types.has('approved_test') ? 'Approved test' : 'Needs review';
  return {
    categories: categories.length ? categories : ['Unknown'],
    disposition,
    city: cities.has(event.assetCity) ? event.assetCity : null,
    sector: ['Banking','Government','Telecom','Healthcare','Energy','Technology'].includes(event.sector) ? event.sector : null,
    artex: toolEvidence.size ? confidence : null,
    observations,
  };
}

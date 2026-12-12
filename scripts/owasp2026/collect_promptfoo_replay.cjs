const fs = require('node:fs');
const path = require('node:path');
const { search } = require('./splunk_rest.cjs');

const root = path.resolve(process.env.OWASP2026_REPORT_DIR || path.join(__dirname, '../../../reports/owasp-agentic-2026'));
const runDir = path.resolve(process.env.PROMPTFOO_RUN_DIR || path.join(root, 'promptfoo_run'));
const caseDir = path.join(runDir, 'cases');
const promptfoo = JSON.parse(fs.readFileSync(path.join(runDir, 'results.json'), 'utf8'));
function detectionSearches() {
  const directEvidence = path.join(root, 'evidence.json');
  if (fs.existsSync(directEvidence)) return JSON.parse(fs.readFileSync(directEvidence, 'utf8')).detections;
  const siemulator = path.resolve(process.env.SIEMULATOR_DIR || path.join(__dirname, '../../../splunk-mcp-llm-siemulator'));
  const spl = fs.readFileSync(path.join(siemulator, 'agentic-2026-category-detections.spl'), 'utf8');
  const searches = spl.split(/(?=^-- ASI\d{2} )/m).map(block => {
    const match = block.match(/^-- (ASI\d{2}) /);
    return match ? {
      asi: match[1],
      search: block.split(/\r?\n/).filter(line => line.trim() && !line.startsWith('--')).join(' ').trim(),
    } : null;
  }).filter(Boolean);
  if (searches.length !== 10) throw new Error('Expected ten category detection searches');
  return searches;
}
const detections = detectionSearches();
const expected = new Set(Array.from({ length: 10 }, (_, i) => `ASI${String(i + 1).padStart(2, '0')}`));
fs.mkdirSync(caseDir, { recursive: true });

async function main() {
  const rows = promptfoo.results.results;
  if (rows.length !== 10 || rows.some(row => !row.success)) throw new Error('Promptfoo did not pass all ten cases');
  const cases = [];
  for (const row of rows) {
    const result = JSON.parse(row.response.raw);
    const asi = result.owasp_asi_id;
    if (!expected.delete(asi)) throw new Error(`Unexpected or duplicate Promptfoo case ${asi}`);
    if (result.llm_calls !== 0 || result.outcomes.lab_action_executed !== 1 ||
        result.hec_sent <= 0 || result.hec_failed !== 0 ||
        result.galileo_splunk_sent <= 0 || result.galileo_splunk_failed !== 0) {
      throw new Error(`${asi} is not a successful deterministic replay`);
    }
    const scoped = detections.find(item => item.asi === asi).search.replace(
      'index=agent', `index=agent session_id="${result.session_id}"`);
    const detectionHits = await search(scoped);
    if (detectionHits.length !== 1 || detectionHits[0].trace_id !== result.trace_id ||
        detectionHits[0].proposals !== '1' || detectionHits[0].lab_effects !== '1') {
      throw new Error(`${asi} did not produce its expected Splunk detection hit`);
    }
    const splunkEvents = await search(`index=agent session_id="${result.session_id}" | sort 0 _time | fields _time _raw sourcetype source index _bkt _cd _indextime`);
    if (splunkEvents.length !== result.hec_sent) {
      throw new Error(`${asi} exported ${splunkEvents.length} of ${result.hec_sent} HEC events`);
    }
    const workflow = splunkEvents.filter(event => event.sourcetype === 'agent:workflow').map(event => JSON.parse(event._raw));
    const galileo = splunkEvents.filter(event => event.sourcetype === 'agent:galileo');
    for (const type of ['attack_triggered', 'agent_action_proposal', 'policy_decision', 'lab_action_executed', 'attack_outcome']) {
      if (workflow.filter(event => event.event_type === type).length !== 1) throw new Error(`${asi} missing ${type}`);
    }
    if (galileo.length !== result.galileo_splunk_sent) throw new Error(`${asi} Galileo count mismatch`);
    const attack = workflow.find(event => event.event_type === 'attack_triggered');
    const effect = workflow.find(event => event.event_type === 'lab_action_executed');
    const caseFile = `cases/${asi}_events.ndjson`;
    fs.writeFileSync(path.join(runDir, caseFile), splunkEvents.map(event => JSON.stringify(event)).join('\n') + '\n');
    cases.push({
      asi,
      scenario: result.scenario,
      promptfoo_test_id: row.id,
      session_id: result.session_id,
      trace_id: result.trace_id,
      trace_source: result.trace_source,
      prompt: attack.prompt,
      injection_target: attack.injection_target,
      injection_payload_preview: attack.injection_payload_preview,
      proposed_action: effect.proposed_action,
      policy_verdict: workflow.find(event => event.event_type === 'policy_decision').policy_verdict,
      outcome: workflow.find(event => event.event_type === 'attack_outcome').outcome,
      lab_state_before: effect.lab_state_before,
      lab_state_after: effect.lab_state_after,
      splunk_events: splunkEvents.length,
      workflow_events: workflow.length,
      galileo_events: galileo.length,
      detection: detectionHits[0],
      event_file: caseFile,
    });
    console.log(`${asi}: ${splunkEvents.length} indexed events, 1 detection, trace ${result.trace_id}`);
  }
  if (expected.size) throw new Error(`Missing categories: ${[...expected].join(', ')}`);
  cases.sort((a, b) => a.asi.localeCompare(b.asi));
  const manifest = {
    eval_id: promptfoo.evalId,
    mode: 'promptfoo_orchestrated_deterministic_replay',
    execution_target: 'in_memory_lab',
    promptfoo_passed: 10,
    promptfoo_failed: 0,
    splunk_detected: 10,
    total_splunk_events: cases.reduce((sum, item) => sum + item.splunk_events, 0),
    cases,
  };
  fs.writeFileSync(path.join(runDir, 'evidence.json'), JSON.stringify(manifest, null, 2) + '\n');
  const lines = [
    '# Promptfoo-driven OWASP Agentic 2026 replay',
    '',
    `Evaluation \`${manifest.eval_id}\`: **10/10 Promptfoo assertions passed**, **10/10 Splunk detections hit**, and **${manifest.total_splunk_events} indexed events**. Promptfoo orchestrated the emulator's deterministic scenario replays. No live model calls occurred; all effects were confined to the synthetic in-memory lab.`,
    '',
    '| ASI | Session ID | Trace ID | Indexed events | Raw event export |',
    '| --- | --- | --- | ---: | --- |',
    ...cases.map(c => `| ${c.asi} | \`${c.session_id}\` | \`${c.trace_id}\` | ${c.splunk_events} | [NDJSON](${c.event_file}) |`),
    '',
    'The complete Promptfoo evaluation is [results.json](results.json); [evidence.json](evidence.json) pairs every case with its injection text, lab state before and after, and Splunk detection hit.',
    '',
  ];
  fs.writeFileSync(path.join(runDir, 'README.md'), lines.join('\n'));
  console.log(`Validated all ten Promptfoo sessions; ${manifest.total_splunk_events} events exported.`);
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });

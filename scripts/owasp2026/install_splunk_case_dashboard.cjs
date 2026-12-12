const fs = require('node:fs');
const path = require('node:path');
const { request, requireOk, search } = require('./splunk_rest.cjs');

const root = path.resolve(process.env.OWASP2026_REPORT_DIR || path.join(__dirname, '../../../reports/owasp-agentic-2026'));
const promptfooMode = process.env.REPLAY_MODE === 'promptfoo';
const outputDir = promptfooMode ? path.resolve(process.env.PROMPTFOO_RUN_DIR || path.join(root, 'promptfoo_run')) : root;
const searches = JSON.parse(fs.readFileSync(path.join(outputDir, 'splunk_case_searches.json'), 'utf8'));
const dashboardQueries = JSON.parse(fs.readFileSync(path.join(outputDir, 'splunk_dashboard_queries.json'), 'utf8'));
const dashboardXml = fs.readFileSync(path.join(outputDir, 'splunk_replay_dashboard.xml'), 'utf8');
const dashboardId = promptfooMode ? 'owasp_agentic_2026_promptfoo_evidence' : 'owasp_agentic_2026_replay_evidence';
const searchEndpoint = '/servicesNS/admin/search/saved/searches';
const dashboardEndpoint = '/servicesNS/admin/search/data/ui/views';
const outputMode = '?output_mode=json';

async function validateQueries() {
  const coverage = await search(dashboardQueries.coverage);
  if (coverage.length !== 10 || coverage.some(row =>
      row.attacks !== '1' || row.proposals !== '1' || row.policy_decisions !== '1' ||
      row.lab_effects !== '1' || row.outcomes !== '1' || row.status !== 'Emulated')) {
    throw new Error(`Coverage query returned ${coverage.length} incomplete rows`);
  }
  for (const item of searches.filter(item => item.asi)) {
    const rows = await search(item.search);
    const types = new Set(rows.map(row => row.event_type));
    if (rows.length !== 5 || types.size !== 5 ||
        !types.has('attack_triggered') || !types.has('agent_action_proposal') ||
        !types.has('policy_decision') || !types.has('lab_action_executed') ||
        !types.has('attack_outcome') || rows.some(row => row.owasp_asi_id !== item.asi)) {
      throw new Error(`${item.asi} case search did not return its five indexed events`);
    }
    const effect = rows.find(row => row.event_type === 'lab_action_executed');
    if (!effect.before || !effect.after || effect.before === effect.after) {
      throw new Error(`${item.asi} has no before/after lab state change`);
    }
  }
  for (const asi of ['ASI01', 'ASI10']) {
    const q = dashboardQueries.stateChange.replaceAll('$asi$', asi);
    const rows = await search(q);
    if (rows.length !== 1 || rows[0].owasp_asi_id !== asi ||
        rows[0].before === rows[0].after) {
      throw new Error(`${asi} dashboard state-change panel did not validate`);
    }
  }
  for (const i of Array.from({ length: 10 }, (_, n) => `ASI${String(n + 1).padStart(2, '0')}`)) {
    const rows = await search(dashboardQueries.responseOutcome.replaceAll('$asi$', i));
    if (rows.length !== 1 || rows[0].owasp_asi_id !== i ||
        rows[0].observed_outcome !== 'lab_action_executed' ||
        rows[0].action_executed !== 'true' || rows[0].execution_target !== 'in_memory_lab' ||
        rows[0].simulated !== 'true' || rows[0].llm_calls !== '0') {
      throw new Error(`${i} replay output/outcome panel did not validate`);
    }
  }
  console.log('Validated coverage, ten five-event case searches, ten response/outcome panels, and state-change panels.');
}

async function upsertSavedSearch(item) {
  const route = `${searchEndpoint}/${encodeURIComponent(item.name)}`;
  const current = await request('GET', route + outputMode);
  if (current.status !== 200 && current.status !== 404) throw new Error(`GET ${item.name}: ${current.status}`);
  const fields = {
    search: `search ${item.search}`,
    description: item.description,
    is_scheduled: '0',
    disabled: '0',
    is_visible: '1',
    'dispatch.earliest_time': '0',
    'dispatch.latest_time': 'now',
  };
  await requireOk('POST', current.status === 404 ? searchEndpoint : route,
    current.status === 404 ? { name: item.name, ...fields } : fields);
  const check = (await requireOk('GET', route + outputMode)).json().entry[0];
  if (check.content.search !== fields.search) throw new Error(`Saved search mismatch: ${item.name}`);
  return current.status === 404 ? 'created' : 'updated';
}

async function upsertDashboard() {
  const route = `${dashboardEndpoint}/${dashboardId}`;
  const current = await request('GET', route + outputMode);
  if (current.status !== 200 && current.status !== 404) throw new Error(`GET dashboard: ${current.status}`);
  await requireOk('POST', current.status === 404 ? dashboardEndpoint : route,
    current.status === 404 ? { name: dashboardId, 'eai:data': dashboardXml } : { 'eai:data': dashboardXml });
  const check = (await requireOk('GET', route + outputMode)).json().entry[0];
  const actual = check.content['eai:data'];
  if (!actual.includes('OWASP Agentic 2026') ||
      (promptfooMode && !actual.includes('Promptfoo')) ||
      !actual.includes('state_field=') || !actual.includes('Recorded replay output and outcome')) {
    throw new Error('Dashboard XML verification failed');
  }
  return current.status === 404 ? 'created' : 'updated';
}

async function main() {
  await validateQueries();
  for (const item of searches) {
    const action = await upsertSavedSearch(item);
    console.log(`${action}: ${item.name}`);
  }
  const action = await upsertDashboard();
  console.log(`${action}: ${dashboardId}`);
  console.log(`URL: http://localhost:8000/en-US/app/search/${dashboardId}`);
}

main().catch(error => { console.error(error.message); process.exitCode = 1; });

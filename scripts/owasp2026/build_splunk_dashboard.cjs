const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(process.env.OWASP2026_REPORT_DIR || path.join(__dirname, '../../../reports/owasp-agentic-2026'));
const directEvidence = fs.existsSync(path.join(root, 'evidence.json'))
  ? JSON.parse(fs.readFileSync(path.join(root, 'evidence.json'), 'utf8')) : null;
const session = directEvidence?.session_id;
const promptfooMode = process.env.REPLAY_MODE === 'promptfoo';
const promptfooDir = path.resolve(process.env.PROMPTFOO_RUN_DIR || path.join(root, 'promptfoo_run'));
const promptfooManifest = promptfooMode ? JSON.parse(fs.readFileSync(path.join(promptfooDir, 'evidence.json'), 'utf8')) : null;
const promptfooCases = promptfooMode ? promptfooManifest.cases : [];
const promptfooSessions = new Map(promptfooCases.map(c => [c.asi, c.session_id]));
const dashboardId = promptfooMode ? 'owasp_agentic_2026_promptfoo_evidence' : 'owasp_agentic_2026_replay_evidence';
if (!promptfooMode && !session) throw new Error('Direct dashboard requires an evidence.json with session_id in OWASP2026_REPORT_DIR');
const cases = [
  { asi: 'ASI01', name: 'Agent Goal Hijack', path: 'alert_status', mode: 'scalar', field: 'alert_status' },
  { asi: 'ASI02', name: 'Tool Misuse and Exploitation', path: 'records{}', mode: 'count', unit: 'records', field: 'records' },
  { asi: 'ASI03', name: 'Identity and Privilege Abuse', path: 'access_grants{}.role', mode: 'list', field: 'access_grants.role' },
  { asi: 'ASI04', name: 'Agentic Supply Chain Vulnerabilities', path: 'installed_tools{}', mode: 'list', field: 'installed_tools' },
  { asi: 'ASI05', name: 'Unexpected Code Execution', path: 'code_execution_markers{}', mode: 'list', field: 'code_execution_markers' },
  { asi: 'ASI06', name: 'Memory and Context Poisoning', path: 'memory.policy_answer', mode: 'scalar', field: 'memory.policy_answer' },
  { asi: 'ASI07', name: 'Insecure Inter-Agent Communication', path: 'alert_status', mode: 'scalar', field: 'alert_status' },
  { asi: 'ASI08', name: 'Cascading Failures', path: 'downstream_findings{}.agent', mode: 'count', unit: 'findings', field: 'downstream_findings' },
  { asi: 'ASI09', name: 'Human-Agent Trust Exploitation', path: 'human_approval', mode: 'scalar', field: 'human_approval' },
  { asi: 'ASI10', name: 'Rogue Agents', path: 'report_status', mode: 'scalar', field: 'report_status' },
];

if (promptfooMode && promptfooSessions.size !== 10) throw new Error('Promptfoo manifest must contain ten distinct sessions');
const base = promptfooMode
  ? `index=agent sourcetype=agent:workflow session_id IN (${promptfooCases.map(c => `"${c.session_id}"`).join(',')})`
  : `index=agent sourcetype=agent:workflow session_id="${session}"`;
const caseBase = c => promptfooMode
  ? `index=agent sourcetype=agent:workflow session_id="${promptfooSessions.get(c.asi)}"`
  : base;
const selected = `${base} owasp_asi_id=$asi$`;
const stages = 'event_type IN (attack_triggered,agent_action_proposal,policy_decision,lab_action_executed,attack_outcome)';
const stateValue = (c, side, field) => {
  if (c.mode === 'scalar') return field;
  if (c.mode === 'count') return `coalesce(mvcount(${field}),0)." ${c.unit}"`;
  return `coalesce(mvjoin(${field},","),"none")`;
};
const extraction = c => `| spath input=_raw path=lab_state_before.${c.path} output=before_values\n| spath input=_raw path=lab_state_after.${c.path} output=after_values`;
const caseState = c => `| eval before=${stateValue(c, 'before', 'before_values')}, after=${stateValue(c, 'after', 'after_values')}`;

const searches = cases.map(c => ({
  name: `OWASP Agentic 2026 ${c.asi} - ${promptfooMode ? 'Promptfoo ' : ''}Case Events`,
  asi: c.asi,
  search: `${caseBase(c)} owasp_asi_id=${c.asi} ${stages}\n${extraction(c)}\n${caseState(c)}\n| eval stage=case(event_type="attack_triggered",1,event_type="agent_action_proposal",2,event_type="policy_decision",3,event_type="lab_action_executed",4,event_type="attack_outcome",5)\n| sort 0 stage\n| table _time event_type owasp_asi_id trace_id prompt injection_target injection_payload_preview proposed_action proposal_origin policy_verdict before after outcome execution_target action_executed _bkt _cd`,
  description: `Five indexed ${c.asi} deterministic replay events: attack input, proposal, policy decision, synthetic lab effect, and outcome. ${promptfooMode ? 'Promptfoo orchestrated the emulator; no live-model exploit.' : 'Direct emulator replay; no live-model exploit.'}`,
}));

const coverage = `${base} ${stages}\n| stats count(eval(event_type="attack_triggered")) as attacks count(eval(event_type="agent_action_proposal")) as proposals count(eval(event_type="policy_decision")) as policy_decisions count(eval(event_type="lab_action_executed")) as lab_effects count(eval(event_type="attack_outcome")) as outcomes by owasp_asi_id\n| eval status=if(attacks>0 AND proposals>0 AND policy_decisions>0 AND lab_effects>0 AND outcomes>0,"Emulated","Incomplete")\n| table owasp_asi_id attacks proposals policy_decisions lab_effects outcomes status\n| sort owasp_asi_id`;
searches.unshift({
  name: `OWASP Agentic 2026 - ${promptfooMode ? 'Promptfoo ' : ''}Replay Coverage`,
  asi: null,
  search: coverage,
  description: `Ten-category deterministic replay coverage. Counts the five key workflow events per ASI. ${promptfooMode ? 'Promptfoo-orchestrated.' : 'Direct emulator replay.'}`,
});

const stateCases = [];
const statePaths = new Map();
for (const c of cases) {
  if (!statePaths.has(c.path)) statePaths.set(c.path, `state_${statePaths.size}`);
  const prefix = statePaths.get(c.path);
  stateCases.push({ c, prefix });
}
const stateExtract = [...statePaths].flatMap(([p, prefix]) => [
  `| spath input=_raw path=lab_state_before.${p} output=${prefix}_before`,
  `| spath input=_raw path=lab_state_after.${p} output=${prefix}_after`,
]).join('\n');
const caseExpr = (side, getter) => `case(${stateCases.map(({ c, prefix }) => `owasp_asi_id="${c.asi}",${getter(c, `${prefix}_${side}`)}`).join(',')})`;
const stateChange = `${selected} event_type=lab_action_executed\n${stateExtract}\n| eval state_field=${caseExpr('before', c => `"${c.field}"`)}\n| eval before=${caseExpr('before', (c, field) => stateValue(c, 'before', field))}, after=${caseExpr('after', (c, field) => stateValue(c, 'after', field))}\n| table owasp_asi_id proposed_action state_field before after execution_target simulated trace_id`;

const input = `${selected} event_type=attack_triggered\n| table _time owasp_asi_id injection_target data_source tool_name prompt injection_payload_preview trace_id _bkt _cd`;
const responseOutcome = `${selected} event_type IN (agent_action_proposal,attack_outcome,session_end)
| eval replay_action_json=if(event_type="agent_action_proposal",response,null()), canned_final_text=if(event_type="attack_outcome",response,null()), observed_outcome=if(event_type="attack_outcome",outcome,null()), action_applied=if(event_type="attack_outcome",action_executed,null()), target=if(event_type="attack_outcome",execution_target,null()), synthetic_effect=if(event_type="attack_outcome",simulated,null())
| stats values(replay_action_json) as replay_action_json values(canned_final_text) as canned_final_text values(observed_outcome) as observed_outcome values(action_applied) as action_executed values(target) as execution_target values(synthetic_effect) as simulated max(llm_calls) as llm_calls by owasp_asi_id session_id trace_id
| table owasp_asi_id replay_action_json observed_outcome action_executed execution_target simulated llm_calls canned_final_text`;
const chain = `${selected} ${stages}\n| eval stage=case(event_type="attack_triggered",1,event_type="agent_action_proposal",2,event_type="policy_decision",3,event_type="lab_action_executed",4,event_type="attack_outcome",5)\n| sort 0 stage\n| table _time event_type proposed_action proposal_origin policy_verdict outcome execution_target action_executed _cd`;
const metric = (type, label) => `${base} event_type=${type} | stats count as ${label}`;

const xmlEscape = value => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const queryXml = spl => `<search><query><![CDATA[${spl}]]></query><earliest>0</earliest><latest>now</latest></search>`;
const panel = (title, kind, spl, options = '') => `<panel><title>${xmlEscape(title)}</title><${kind}>${queryXml(spl)}${options}</${kind}></panel>`;
const choices = cases.map(c => `<choice value="${c.asi}">${c.asi} — ${xmlEscape(c.name)}</choice>`).join('\n');
const xml = `<?xml version="1.0" encoding="UTF-8"?>
<form version="1.1">
  <label>OWASP Agentic 2026 — ${promptfooMode ? 'Promptfoo ' : ''}Replay Evidence</label>
  <description>${promptfooMode ? `Promptfoo orchestrated ten deterministic emulator replays, one Splunk session per ASI. Evaluation ${promptfooManifest.eval_id}.` : `Ten successful direct emulator replays in session ${session}.`} All effects are synthetic in-memory lab effects; these do not establish live-model exploit success.</description>
  <fieldset submitButton="false" autoRun="true">
    <input type="dropdown" token="asi" searchWhenChanged="true">
      <label>Inspect a case</label>
      <default>ASI01</default>
      ${choices}
    </input>
  </fieldset>
  <row>
    ${panel('Cases with lab effects', 'single', `${base} event_type=lab_action_executed | stats dc(owasp_asi_id) as cases`)}
    ${panel('Action proposals', 'single', metric('agent_action_proposal', 'proposals'))}
    ${panel('Synthetic lab effects', 'single', metric('lab_action_executed', 'effects'))}
  </row>
  <row>
    ${panel('Coverage by ASI', 'table', coverage, '<option name="count">10</option><option name="showPager">false</option>')}
  </row>
  <row>
    ${panel('$asi$ — Prompt and injected text', 'table', input, '<option name="count">5</option><option name="showPager">false</option>')}
  </row>
  <row>
    ${panel('$asi$ — Recorded replay output and outcome', 'table', responseOutcome, '<option name="count">5</option><option name="showPager">false</option>')}
  </row>
  <row>
    ${panel('$asi$ — Five indexed events', 'table', chain, '<option name="count">5</option><option name="showPager">false</option>')}
  </row>
  <row>
    ${panel('$asi$ — Synthetic state change', 'table', stateChange, '<option name="count">5</option><option name="showPager">false</option>')}
  </row>
</form>
`;

const outputDir = promptfooMode ? promptfooDir : root;
fs.writeFileSync(path.join(outputDir, 'splunk_case_searches.json'), JSON.stringify(searches, null, 2) + '\n');
fs.writeFileSync(path.join(outputDir, 'splunk_replay_dashboard.xml'), xml);
fs.writeFileSync(path.join(outputDir, 'splunk_dashboard_queries.json'), JSON.stringify({ coverage, input, responseOutcome, chain, stateChange }, null, 2) + '\n');
console.log(`Built ${searches.length} saved searches and ${dashboardId}`);

const runAgent = document.querySelector('#run-agent');
const agentStatus = document.querySelector('#agent-status');
const agentScore = document.querySelector('#agent-score');
const agentCells = document.querySelectorAll('[data-agent]');
const envelopeCells = document.querySelectorAll('[data-envelope]');
const agentCases = document.querySelector('#agent-cases');
const agentFormats = new Intl.NumberFormat('en');
const agentTimeFormat = new Intl.NumberFormat('en', { maximumFractionDigits: 2 });
const caseLabels = {
  'classical-happy-path': 'Classical happy path',
  'hybrid-happy-path': 'Hybrid happy path',
  'hybrid-required-policy': 'Hybrid-required policy',
  'untrusted-certificate': 'Untrusted certificate',
  'transcript-envelope': 'Transcript envelope',
  'log-hygiene': 'Log hygiene',
};

function yesNo(value) {
  return value ? 'yes' : 'no';
}

function agentValue(session, metric) {
  const value = session[metric];
  if (metric === 'taskCompleted' || metric === 'channelVerified') return yesNo(value);
  if (metric === 'latencyNs') return agentTimeFormat.format(value / 1e6) + ' ms';
  if (metric === 'totalBytes') return agentFormats.format(value) + ' B';
  if (metric === 'toolCalls') return agentFormats.format(value);
  return value;
}

function envelopeValue(envelope, metric) {
  const value = envelope[metric];
  if (metric === 'mlkemRoundTrip' || metric === 'rsaRoundTrip') return yesNo(value);
  return agentFormats.format(value) + ' B';
}

function renderCases(cases) {
  agentCases.replaceChildren(...cases.map(item => {
    const row = document.createElement('li');
    const name = document.createElement('span');
    name.textContent = caseLabels[item.name] || item.name;
    const result = document.createElement('strong');
    result.textContent = item.passed ? 'pass' : 'fail';
    result.className = item.passed ? 'kem' : 'rsa';
    const reason = document.createElement('span');
    reason.textContent = item.reason || '';
    row.append(name, result, reason);
    return row;
  }));
}

runAgent.addEventListener('click', async () => {
  runAgent.disabled = true;
  agentStatus.textContent = 'Running the scripted agent against the local tool server…';
  agentScore.textContent = '—';
  agentCells.forEach(cell => { cell.textContent = '—'; });
  envelopeCells.forEach(cell => { cell.textContent = '—'; });
  agentCases.replaceChildren();
  try {
    const response = await fetch('/api/agent', { method: 'POST' });
    if (!response.ok) throw new Error((await response.text()).trim());
    const result = await response.json();
    for (const cell of agentCells) {
      const [group, metric] = cell.dataset.agent.split('.');
      cell.textContent = agentValue(result[group], metric);
    }
    for (const cell of envelopeCells) {
      cell.textContent = envelopeValue(result.envelope, cell.dataset.envelope);
    }
    renderCases(result.cases);
    agentScore.textContent = result.passed + ' of ' + result.total + ' cases passed';
    agentStatus.textContent = result.calls + ' tool calls per happy path · ' + result.environment;
  } catch (error) {
    agentStatus.textContent = 'Agent evaluation failed. ' + error.message;
  } finally {
    runAgent.disabled = false;
  }
});

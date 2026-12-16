const run = document.querySelector('#run');
const status = document.querySelector('#status');
const formats = new Intl.NumberFormat('en', { maximumFractionDigits: 1 });

run.addEventListener('click', async () => {
  run.disabled = true;
  status.textContent = 'Generating fresh keys and verifying each exchange…';
  document.querySelectorAll('[data-metric]').forEach(cell => { cell.textContent = '—'; });
  document.querySelector('#environment').textContent = 'Median of 7 fresh exchanges';
  try {
    const response = await fetch('/api/compare', { method: 'POST' });
    if (!response.ok) throw new Error((await response.text()).trim());
    const result = await response.json();
    for (const cell of document.querySelectorAll('[data-metric]')) {
      const [algorithm, metric] = cell.dataset.metric.split('.');
      const value = result[algorithm][metric];
      const bytes = metric === 'publicKey' || metric === 'ciphertext';
      cell.textContent = bytes ? formats.format(value) + ' B'
        : value >= 1e6 ? formats.format(value / 1e6) + ' ms'
          : formats.format(value / 1e3) + ' µs';
    }
    document.querySelector('#environment').textContent = result.trials + ' trials per method · ' + result.environment;
    status.textContent = 'All ' + (result.trials * 2) + ' exchanges matched.';
  } catch (error) {
    status.textContent = 'Comparison failed. ' + error.message;
  } finally {
    run.disabled = false;
  }
});

const noise = document.querySelector('#noise');
function updateToy() {
  const error = Number(noise.value);
  const mod17 = value => ((value % 17) + 17) % 17;
  document.querySelector('#noiseValue').textContent = error;
  document.querySelector('#error').textContent = error;
  document.querySelector('#vector').textContent = 'b = [' + mod17(3 * 2 + 5 * 3 + error) + ', ' + mod17(7 * 2 + 2 * 3 - 1) + ']';
}
noise.addEventListener('input', updateToy);
updateToy();

const runTLS = document.querySelector('#run-tls');
const tlsStatus = document.querySelector('#tls-status');
const tlsCertificate = document.querySelector('#tls-certificate');
const tlsCells = document.querySelectorAll('[data-tls]');
const tlsTimeFormat = new Intl.NumberFormat("en", { maximumFractionDigits: 2 });
const timeLabel = nanoseconds => tlsTimeFormat.format(nanoseconds / 1e6) + ' ms';

function summarizeTLS(samples) {
  const values = get => samples.map(get).sort((a, b) => a - b);
  const median = sorted => sorted[Math.floor(sorted.length / 2)];
  const latency = values(sample => sample.latencyNs);
  const bytes = get => formats.format(median(values(get))) + ' B';
  return {
    latencyNs: timeLabel(median(latency)),
    range: timeLabel(latency[0]) + ' – ' + timeLabel(latency.at(-1)),
    clientBytes: bytes(sample => sample.clientBytes),
    serverBytes: bytes(sample => sample.serverBytes),
    total: bytes(sample => sample.clientBytes + sample.serverBytes),
  };
}

runTLS.addEventListener('click', async () => {
  runTLS.disabled = true;
  tlsCertificate.textContent = '';
  tlsStatus.textContent = 'Verifying fresh handshakes for both groups…';
  tlsCells.forEach(cell => { cell.textContent = '—'; });
  try {
    const response = await fetch('/api/tls', {method: 'POST'});
    if (!response.ok) throw new Error((await response.text()).trim());
    const result = await response.json();
    const summaries = {x25519: summarizeTLS(result.x25519), hybrid: summarizeTLS(result.hybrid)};
    for (const cell of tlsCells) {
      const [group, measurement] = cell.dataset.tls.split('.');
      cell.textContent = summaries[group][measurement];
    }
    tlsStatus.textContent = result.trials + ' verified handshakes per group · fresh connections';
    tlsCertificate.textContent = 'Shared RSA certificate · SHA-256 ' + result.fingerprint.slice(0, 16) + '…';
  } catch (error) {
    tlsStatus.textContent = error.message;
  } finally {
    runTLS.disabled = false;
  }
});

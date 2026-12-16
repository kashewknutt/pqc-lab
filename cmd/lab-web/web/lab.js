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

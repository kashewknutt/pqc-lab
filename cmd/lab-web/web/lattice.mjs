const seed = 42;
const secret = [2, 3];
const mod = (value, q) => ((value % q) + q) % q;

function randomStream() {
  let state = seed;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 2 ** 32;
  };
}

export function experiment(q, bound, count) {
  const next = randomStream();
  const samples = Array.from({length: count}, () => {
    const a = [Math.floor(next() * q), Math.floor(next() * q)];
    const error = Math.floor(next() * (2 * bound + 1)) - bound;
    return {a, error, b: mod(a[0] * secret[0] + a[1] * secret[1] + error, q)};
  });

  let candidates = Array.from({length: q * q}, (_, i) => [i % q, Math.floor(i / q)]);
  const history = [candidates.length];
  for (const {a, b} of samples) {
    candidates = candidates.filter(([x, y]) => {
      const residue = mod(b - a[0] * x - a[1] * y, q);
      return Math.min(residue, q - residue) <= bound;
    });
    history.push(candidates.length);
  }
  return {samples, candidates, history};
}

function drawGrid(canvas, q, candidates) {
  const ctx = canvas.getContext('2d');
  const cell = canvas.width / q;
  const gap = Math.min(3, cell * 0.16);
  const draw = (x, y, color) => {
    ctx.fillStyle = color;
    ctx.fillRect(x * cell + gap / 2, (q - 1 - y) * cell + gap / 2, cell - gap, cell - gap);
  };
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  for (let y = 0; y < q; y++) {
    for (let x = 0; x < q; x++) draw(x, y, '#314145');
  }
  for (const [x, y] of candidates) draw(x, y, '#bcf78a');
  draw(...secret, '#f5c886');
  canvas.setAttribute('aria-label', q + ' by ' + q + ' grid with ' + candidates.length + ' fitting candidates. The generated secret is (2, 3).');
}

function mount() {
  const controls = ['modulus', 'noise', 'sample-count'].map(id => document.getElementById(id));
  const [modulus, noise, sampleCount] = controls;
  const canvas = document.querySelector('#candidate-grid');
  const format = new Intl.NumberFormat('en');
  function render() {
    const q = modulus.valueAsNumber;
    noise.max = Math.floor(q / 2);
    const bound = noise.valueAsNumber;
    const count = sampleCount.valueAsNumber;
    for (const control of controls) {
      document.getElementById(control.id + '-value').value = control.value;
    }
    const {samples, candidates, history} = experiment(q, bound, count);
    document.querySelector('#candidate-count').textContent =
      format.format(candidates.length) + ' of ' + format.format(q * q) + ' candidates fit';
    drawGrid(canvas, q, candidates);

    const rows = history.map((remaining, index) => {
      const item = document.createElement('li');
      const label = document.createElement('span');
      label.textContent = index ? 'Sample ' + index : 'Before samples';
      const meter = document.createElement('meter');
      meter.max = q * q;
      meter.value = remaining;
      meter.setAttribute('aria-hidden', 'true');
      const value = document.createElement('strong');
      value.textContent = format.format(remaining);
      item.append(label, meter, value);
      return item;
    });
    document.querySelector('#candidate-history').replaceChildren(...rows);

    const sampleRows = samples.map(({a, b, error}, index) => {
      const row = document.createElement('tr');
      for (const value of [index + 1, '(' + a.join(', ') + ')', b, error]) {
        row.insertCell().textContent = value;
      }
      return row;
    });
    document.querySelector('#sample-values').replaceChildren(...sampleRows);
    document.querySelector('#sample-details').hidden = count === 0;
  }

  controls.forEach(control => control.addEventListener('input', render));
  render();
}

if (typeof document !== 'undefined') mount();

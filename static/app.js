// Small improvements for the pages. All security checks happen on the server.
const $ = (s) => document.querySelector(s);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const csrf = $('meta[name=csrf]').content;

// ---------- sounds (can be turned off on the account page)
const store = {
  get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
  set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
};
const soundOn = () => store.get('sound') !== 'off';
let audio;
function tone(freqs, length = 0.35) {
  if (!soundOn()) return;
  audio ||= new AudioContext();
  freqs.forEach((f, i) => {
    const o = audio.createOscillator(), v = audio.createGain(), t = audio.currentTime + i * 0.11;
    o.frequency.value = f;
    v.gain.setValueAtTime(0.0001, t);
    v.gain.exponentialRampToValueAtTime(0.09, t + 0.01);
    v.gain.exponentialRampToValueAtTime(0.0001, t + length);
    o.connect(v).connect(audio.destination);
    o.start(t); o.stop(t + length);
  });
}
const good = () => tone([587, 880]), bad = () => tone([233, 175], 0.45);
addEventListener('pointerdown', (e) => { if (e.target.closest('button, .btn, input')) tone([1500], 0.03); });

const soundButton = $('#sound');
if (soundButton) {
  const show = () => { soundButton.textContent = soundOn() ? 'On' : 'Off'; };
  soundButton.onclick = () => { store.set('sound', soundOn() ? 'off' : 'on'); show(); };
  show();
}

// ---------- short messages
let toastTimer;
function toast(text, kind = '') {
  const t = $('#toast');
  t.textContent = text; t.className = 'msg ' + kind; t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 5000);
}

// ---------- password strength
const pw = $('[data-meter]');
if (pw) {
  const box = $('.meter'), fill = $('.meter i'), text = $('#meter-text'), hint = text.textContent;
  pw.oninput = () => {
    const v = pw.value, enough = v.length >= 12 && new Set(v).size >= 5;
    const strong = enough && v.length >= 14 && /[^a-z]/i.test(v);
    box.hidden = !v;
    fill.style.width = Math.min(100, v.length * 7) + '%';
    fill.className = strong ? 'ok' : enough ? 'mid' : '';
    text.className = 'hint ' + (!v ? '' : enough ? 'fine' : 'weak');
    text.textContent = !v ? hint : strong ? 'Strong password' : enough ? 'Good. Longer is stronger.' : 'Too weak: use 12 or more characters';
  };
}

// ---------- upload, with drag and drop
const drop = $('#drop'), input = $('#file');
if (drop) {
  const upload = async (file) => {
    if (file.size > 10 * 1024 * 1024) { bad(); return toast('That file is larger than 10 MB.', 'bad'); }
    const panel = $('#steps'), steps = [...panel.querySelectorAll('li')];
    $('#steps-name').textContent = file.name;
    steps.forEach((s) => { s.className = ''; });
    steps[0].className = 'now'; panel.hidden = false; input.disabled = true;
    const body = new FormData(); body.append('file', file);
    try {
      const r = await fetch(drop.action, { method: 'POST', body, headers: { Accept: 'application/json', 'X-CSRF-Token': csrf } });
      if (r.status === 401) { location.href = '/login'; return; }
      const reply = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(reply.error || 'The upload failed. Please try again.');
      for (const s of steps) { s.className = 'done'; await wait(320); }
      good(); await wait(600); location.reload();
    } catch (e) {
      panel.hidden = true; input.disabled = false; input.value = ''; bad();
      toast(e instanceof TypeError ? 'No connection. Check your internet and try again.' : e.message, 'bad');
    }
  };
  input.onchange = () => input.files[0] && upload(input.files[0]);
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove('over'); if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); };
}

// ---------- download: the server checks the file first
document.querySelectorAll('[data-download]').forEach((a) => {
  a.onclick = async (e) => {
    e.preventDefault();
    const name = a.dataset.download;
    toast('Checking the file before opening it…');
    try {
      const r = await fetch(a.href, { headers: { Accept: 'application/json' } });
      if (r.status === 409) {
        $('#toast').hidden = true; $('#blocked-name').textContent = name;
        bad(); return $('#blocked').showModal();
      }
      if (!r.ok) { location.href = a.href; return; }
      const link = document.createElement('a'), url = URL.createObjectURL(await r.blob());
      link.href = url; link.download = name; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      good(); toast(`Check passed. ${name} is unchanged.`, 'good');
    } catch { bad(); toast('No connection. Check your internet and try again.', 'bad'); }
  };
});

// ---------- ask before deleting
document.querySelectorAll('[data-confirm]').forEach((form) => {
  form.onsubmit = (e) => {
    e.preventDefault();
    const d = $('#confirm'); d.returnValue = 'no';
    $('#confirm-text').textContent = form.dataset.confirm;
    d.onclose = () => { if (d.returnValue === 'yes') form.submit(); };
    d.showModal();
  };
});

// ---------- show times in the viewer's own time zone
document.querySelectorAll('time').forEach((t) => {
  t.textContent = new Date(t.dateTime).toLocaleString([], { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
});

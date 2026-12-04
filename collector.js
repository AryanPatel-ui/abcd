// Browser-side input only. The visit_id stays in the HttpOnly cookie.
(() => {
  const events = [];
  let touchSeen = false;
  let keydownSeen = false;
  let flagsChanged = false;
  let lastMoveAt = 0;
  let sending = Promise.resolve();
  const collectorStatus = document.querySelector('#collector-status');
  if (collectorStatus) collectorStatus.textContent = 'Collector ready; waiting for activity.';

  function showCollectorStatus(message) {
    if (collectorStatus) collectorStatus.textContent = message;
  }

  function flush(useBeacon = false) {
    if (events.length === 0 && !flagsChanged) return;
    const batch = events.splice(0, 50);
    const payload = JSON.stringify({ events: batch, touch: touchSeen, keydown: keydownSeen });
    flagsChanged = false;
    if (useBeacon && navigator.sendBeacon) {
      navigator.sendBeacon('/telemetry', new Blob([payload], { type: 'application/json' }));
      return;
    }
    showCollectorStatus('Sending interaction signals…');
    sending = sending.then(() => fetch('/telemetry', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'same-origin',
      body: payload,
      keepalive: true,
    })).then((response) => {
      showCollectorStatus(response.ok ? 'Interaction signals sent.' : 'Signals could not be accepted.');
    }).catch(() => showCollectorStatus('Signals could not be sent.'));
  }

  document.addEventListener('mousemove', (event) => {
    const now = Date.now();
    if (now - lastMoveAt < 16) return;
    lastMoveAt = now;
    events.push({ type: 'move', t: now, x: event.clientX, y: event.clientY });
    if (events.length >= 50) flush();
  }, { passive: true });

  document.addEventListener('pointerdown', (event) => {
    if (event.pointerType === 'touch') {
      touchSeen = true;
      flagsChanged = true;
    } else if (event.button >= 0 && event.button <= 2) {
      events.push({ type: 'click', t: Date.now(), button: event.button });
      if (events.length >= 50) flush();
    }
  }, { passive: true });

  document.addEventListener('touchstart', () => {
    touchSeen = true;
    flagsChanged = true;
  }, { passive: true });

  document.addEventListener('keydown', () => {
    keydownSeen = true;
    flagsChanged = true;
  }, { passive: true });

  setInterval(() => flush(), 1000);
  window.addEventListener('pagehide', () => flush(true));

  const tapButton = document.querySelector('#tap-button');
  const tapCount = document.querySelector('#tap-count');
  if (tapButton && tapCount) {
    let count = 0;
    tapButton.addEventListener('click', () => {
      count += 1;
      tapCount.textContent = `${count} ${count === 1 ? 'click' : 'clicks'}`;
    });
  }

  // A protected form should send queued events before its request is scored.
  document.querySelectorAll('form[action="/login"]').forEach((form) => {
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      flush();
      await sending;
      const resultBox = document.querySelector('#result');
      const button = form.querySelector('button[type="submit"]');
      if (button) button.disabled = true;
      try {
        const response = await fetch(form.action, { method: 'POST', credentials: 'same-origin' });
        const body = await response.text();
        let message = body;
        if (response.status === 403 &&
            (response.headers.get('Content-Type') || '').toLowerCase().includes('application/json')) {
          try {
            const result = JSON.parse(body);
            if (result.challenge_url) {
              window.location.assign(result.challenge_url);
              return;
            }
            message = result.detail || result.result || body;
          } catch (_) {
            // Keep the original response if a server sends malformed JSON.
          }
        }
        if (resultBox) {
          resultBox.textContent = message;
          resultBox.classList.toggle('error', !response.ok);
        }
      } catch (_) {
        if (resultBox) {
          resultBox.textContent = 'Could not reach the server. Please try again.';
          resultBox.classList.add('error');
        }
      } finally {
        if (button) button.disabled = false;
      }
    });
  });
})();

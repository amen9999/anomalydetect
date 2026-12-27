const form = document.getElementById('log-form');
const button = form.querySelector('button');
const loadingNote = document.getElementById('loading-note');

async function sendLog() {
  button.disabled = true;
  button.textContent = 'Adding...';
  // Only the first log is slow, so the note stays hidden the rest of the time
  const timer = setTimeout(() => { loadingNote.hidden = false; }, 2000);
  try {
    const response = await fetch(form.action, { method: 'POST', body: new FormData(form) });
    return await response.json();
  } finally {
    clearTimeout(timer);
    loadingNote.hidden = true;
    button.textContent = 'Add Log';
    button.disabled = false;
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  let result;
  try {
    result = await sendLog();
  } catch {
    alert('The log could not be added. Check the terminal where the server runs.');
    return;
  }
  if (!result.success) {
    alert(result.error || Object.values(result.errors).flat().join('\n'));
    return;
  }
  const text = result.is_anomaly
    ? `Anomaly detected! Score: ${result.anomaly_score}`
    : 'Log added successfully!';
  // OK refreshes the list of anomalies, Cancel keeps the form as it is
  if (confirm(text)) {
    window.location.reload();
  }
});

const form = document.getElementById('log-form');
const button = form.querySelector('button');

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  button.disabled = true;
  try {
    const response = await fetch(form.action, { method: 'POST', body: new FormData(form) });
    const result = await response.json();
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
  } catch {
    alert('The log could not be added. Check the terminal where the server runs.');
  } finally {
    button.disabled = false;
  }
});

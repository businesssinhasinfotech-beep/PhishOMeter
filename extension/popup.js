const scanBtn = document.getElementById('scanBtn');
const selectedText = document.getElementById('selectedText');
const result = document.getElementById('result');

async function scanText(text) {
  result.textContent = 'Scanning...';
  const response = await fetch('http://localhost:4000/api/scan-email', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rawText: text })
  });
  const data = await response.json();
  if (data.success) {
    result.textContent = JSON.stringify(data.result, null, 2);
  } else {
    result.textContent = data.error || 'Scan failed';
  }
}

scanBtn.addEventListener('click', () => {
  const text = selectedText.value.trim();
  if (!text) {
    result.textContent = 'Please paste or select text to scan.';
    return;
  }
  scanText(text);
});

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (!tabs[0]) return;
  chrome.scripting.executeScript(
    {
      target: { tabId: tabs[0].id },
      func: () => window.getSelection().toString()
    },
    (results) => {
      if (results && results[0] && results[0].result) {
        selectedText.value = results[0].result;
      }
    }
  );
});

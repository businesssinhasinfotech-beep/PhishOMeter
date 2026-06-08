chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'scan-selected-text',
    title: 'Scan selected text with PhishOMeter',
    contexts: ['selection']
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'scan-selected-text' && tab?.id) {
    chrome.scripting.executeScript(
      {
        target: { tabId: tab.id },
        func: () => window.getSelection().toString()
      },
      (results) => {
        const selected = results?.[0]?.result || '';
        if (!selected) return;
        fetch('http://localhost:4000/api/scan-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rawText: selected })
        })
          .then((response) => response.json())
          .then((data) => {
            chrome.notifications.create({
              type: 'basic',
              title: 'PhishOMeter Scan Result',
              message: data.success ? `Risk: ${data.result.category} (${data.result.riskScore})` : 'Scan failed'
            });
          });
      }
    );
  }
});

const page = document.body.dataset.page;
const navLinks = document.querySelectorAll('.nav-link');
const topnavLinks = document.querySelectorAll('.topnav-links a');
const pageAlert = document.getElementById('pageAlert');
const resultSummary = document.getElementById('resultSummary');
const resultDetails = document.getElementById('resultDetails');
const scanOutput = document.getElementById('scanOutput');
const riskBadge = document.getElementById('riskBadge');
const totalScanned = document.getElementById('totalScanned');
const phishingDetected = document.getElementById('phishingDetected');
const detectionAccuracy = document.getElementById('detectionAccuracy');
const emailText = document.getElementById('emailText');
const emailIdInput = document.getElementById('emailIdInput');
const urlInput = document.getElementById('urlInput');
const smsText = document.getElementById('smsText');
const socialText = document.getElementById('socialText');
const scanEmailBtn = document.getElementById('scanEmailBtn');
const scanEmailIdBtn = document.getElementById('scanEmailIdBtn');
const scanUrlBtn = document.getElementById('scanUrlBtn');
const scanSmsBtn = document.getElementById('scanSmsBtn');
const scanSocialBtn = document.getElementById('scanSocialBtn');
const simulateBtn = document.getElementById('simulateBtn');
const simulationOutput = document.getElementById('simulationOutput');
const clearResultBtn = document.getElementById('clearResultBtn');
const phoneIpInput = document.getElementById('phoneIpInput');
const phoneIpInputLabel = document.getElementById('phoneIpInputLabel');
const phoneIpHelperText = document.getElementById('phoneIpHelperText');
const scanPhoneIpBtn = document.getElementById('scanPhoneIpBtn');
const scanModeRadios = document.querySelectorAll('input[name="scanMode"]');
const ipTypeRadios = document.querySelectorAll('input[name="ipType"]');
const ipOptions = document.getElementById('ipOptions');
const profileButton = document.getElementById('profileButton');
const profileDrawer = document.getElementById('profileDrawer');
const profileDrawerClose = document.getElementById('profileDrawerClose');
const drawerLinks = document.querySelectorAll('.drawer-content a');
const profileOverlay = document.createElement('div');
profileOverlay.className = 'profile-overlay';
document.body.appendChild(profileOverlay);

function activateNavigation() {
  const currentPage = window.location.pathname.split('/').pop();
  navLinks.forEach(link => {
    const linkPage = link.getAttribute('href')?.split('/').pop();
    link.classList.toggle('active', linkPage === currentPage);
  });
  topnavLinks.forEach(link => {
    const linkPage = link.getAttribute('href')?.split('/').pop();
    link.classList.toggle('active', linkPage === currentPage);
  });
  drawerLinks.forEach(link => {
    const linkPage = link.getAttribute('href')?.split('/').pop();
    link.classList.toggle('active', linkPage === currentPage);
    link.addEventListener('click', () => toggleProfileDrawer(false));
  });
}

function showMessage(message, type = 'info') {
  if (!pageAlert) return;
  pageAlert.textContent = message;
  pageAlert.style.borderColor = type === 'error' ? 'rgba(239, 68, 68, 0.4)' : 'rgba(59, 130, 246, 0.4)';
}

// Small, non-blocking toast notifications for short confirmations
function showToast(message, type = 'info', timeout = 3000) {
  let container = document.getElementById('toastContainer');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toastContainer';
    container.className = 'toast-container';
    document.body.appendChild(container);
  }

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  container.appendChild(toast);

  // entrance animation
  requestAnimationFrame(() => toast.classList.add('visible'));

  const remove = () => {
    toast.classList.remove('visible');
    setTimeout(() => toast.remove(), 260);
  };

  setTimeout(remove, timeout);
  toast.addEventListener('click', remove);
}

function setButtonLoading(button, loading) {
  if (!button) return;
  if (!button.dataset.originalText) {
    button.dataset.originalText = button.textContent;
  }
  button.disabled = loading;
  button.classList.toggle('loading', loading);
  button.textContent = loading ? 'Loading...' : button.dataset.originalText;
}

function toggleProfileDrawer(open) {
  if (!profileDrawer) return;
  profileDrawer.classList.toggle('open', open);
  profileOverlay.classList.toggle('open', open);
  document.body.style.overflow = open ? 'hidden' : '';
}

profileButton?.addEventListener('click', () => toggleProfileDrawer(true));
profileDrawerClose?.addEventListener('click', () => toggleProfileDrawer(false));
profileOverlay?.addEventListener('click', () => toggleProfileDrawer(false));
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') {
    toggleProfileDrawer(false);
  }
});

function saveScanResult(result) {
  sessionStorage.setItem('latestScanResult', JSON.stringify(result));
  // Lightweight history entry + payload map for click-to-open
  try {
    const histRaw = localStorage.getItem('scanHistory');
    const hist = histRaw ? JSON.parse(histRaw) : [];
    const payloadsRaw = localStorage.getItem('scanPayloads');
    const payloads = payloadsRaw ? JSON.parse(payloadsRaw) : {};
    const when = result.timestamp || new Date().toISOString();
    const type = result.mode || (result.phone ? 'phone' : result.ip ? 'ip' : 'general');
    const title = result.verdict || result.category || (type ? type.toUpperCase() : 'SCAN');
    const label = `${title} SCAN`;
    const id = `${Date.now()}-${Math.floor(Math.random()*9000+1000)}`;
    const meta = {
      id,
      label,
      time: when,
      type,
      scannedBy: result.scannedBy || result.meta?.scannedBy || null
    };
    hist.unshift(meta);
    if (hist.length > 200) hist.length = 200;
    payloads[id] = result;
    localStorage.setItem('scanHistory', JSON.stringify(hist));
    localStorage.setItem('scanPayloads', JSON.stringify(payloads));
    showToast('Scan result saved to session.', 'success', 2500);
  } catch (e) {
    console.warn('Failed to append scan history', e);
    try { showToast('Scan result saved (history unavailable).', 'info', 2200); } catch (_) {}
  }
}

function loadScanHistory() {
  try {
    const raw = localStorage.getItem('scanHistory');
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function clearScanHistory() {
  localStorage.removeItem('scanHistory');
}

function showScanPreview(payload, anchorEl) {
  let preview = document.getElementById('scanPreview');
  if (!preview) {
    preview = document.createElement('div');
    preview.id = 'scanPreview';
    preview.className = 'scan-preview';
    document.body.appendChild(preview);
  }

  // Build snippet
  let snippet = '';
  if (payload.mode === 'screenshot' && payload.extracted) {
    snippet = payload.extracted.substring(0, 300);
  } else if (payload.phone) {
    snippet = `Phone: ${payload.phone.input || payload.phone.validation?.formatted || ''}\nRisk: ${payload.phone.risk?.risk || 'N/A'}\nSpam: ${payload.phone.risk?.spam ? 'Yes' : 'No'}`;
  } else if (payload.ip) {
    snippet = `IP: ${payload.ip.input || ''}\nCountry: ${payload.ip.geolocation?.countryName || payload.ip.geolocation?.country || 'N/A'}\nOrg: ${payload.ip.geolocation?.org || 'N/A'}`;
  } else if (payload.result?.text || payload.rawText) {
    const t = payload.result?.text || payload.rawText || '';
    snippet = t.substring(0, 300);
  } else {
    snippet = JSON.stringify(payload).substring(0, 300);
  }

  preview.textContent = snippet + (snippet.length >= 300 ? '…' : '');

  const rect = anchorEl.getBoundingClientRect();
  const top = rect.top + window.scrollY;
  const left = rect.right + 12 + window.scrollX;
  preview.style.top = `${top}px`;
  preview.style.left = `${left}px`;
  preview.classList.add('visible');
}

function hideScanPreview() {
  const preview = document.getElementById('scanPreview');
  if (preview) preview.classList.remove('visible');
}

function renderScanHistory(filter = '') {
  const container = document.getElementById('scanHistoryContainer');
  if (!container) return;
  const hist = loadScanHistory();
  const q = (filter || '').toLowerCase().trim();
  const sort = document.getElementById('scanSort')?.value || 'newest';
  const time24 = !!JSON.parse(localStorage.getItem('timeFormat24') || 'false');

  let items = hist.filter(it => {
    if (!q) return true;
    const t = (it.label || '').toLowerCase();
    const timeStr = new Date(it.time).toLocaleString().toLowerCase();
    return t.includes(q) || timeStr.includes(q) || String(it.time).includes(q);
  });

  if (sort === 'newest') items = items.sort((a,b) => new Date(b.time) - new Date(a.time));
  else items = items.sort((a,b) => new Date(a.time) - new Date(b.time));

  items = items.slice(0, 200);

  if (items.length === 0) {
    container.innerHTML = '<div class="result-card" style="padding:12px"><div class="result-body"><div class="result-title">No scans found</div><div class="result-meta">Try a different time or scan type</div></div></div>';
    return;
  }

  // Inline SVG icons for polish
  const ICON_SVGS = {
    screenshot: '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><rect x="3" y="5" width="18" height="14" rx="2" stroke="currentColor" stroke-width="1.5"/><circle cx="8.5" cy="10.5" r="1.5" fill="currentColor"/><path d="M21 19l-4-4-3 3-5-5-4 6" stroke="currentColor" stroke-width="1.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    phone: '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.86 19.86 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6A19.86 19.86 0 0 1 3.08 4.18 2 2 0 0 1 5 2h3a2 2 0 0 1 2 1.72c.12.83.36 1.64.72 2.4a2 2 0 0 1-.45 2.11L9.91 9.91a16 16 0 0 0 6 6l1.68-1.68a2 2 0 0 1 2.11-.45c.76.36 1.57.6 2.4.72A2 2 0 0 1 22 16.92z" stroke="currentColor" stroke-width="1.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    ip: '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M2.05 6.05h19.9M2.05 17.95h19.9M12 2.05v19.9" stroke="currentColor" stroke-width="1" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    email: '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><rect x="3" y="5" width="18" height="14" rx="2" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M3 7l8.5 6L20 7" stroke="currentColor" stroke-width="1.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    general: '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><circle cx="11" cy="11" r="7" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M21 21l-4.35-4.35" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/></svg>'
  };

  container.innerHTML = items.map(it => {
    const when = new Date(it.time).toLocaleString(undefined, { hour:'numeric', minute:'2-digit', hour12: !time24 });
    const iconSVG = ICON_SVGS[it.type] || ICON_SVGS.general;
    const scannedBy = it.scannedBy ? ` • by ${it.scannedBy}` : '';
    return `<div class="result-card" data-id="${it.id}" style="cursor:pointer;padding:12px;display:flex;align-items:center;gap:12px">
      <div style="width:44px;text-align:center;font-size:20px;color:var(--primary)">${iconSVG}</div>
      <div class="result-body">
        <div class="result-title">${it.label}</div>
        <div class="result-meta">${when}${scannedBy}</div>
      </div>
    </div>`;
  }).join('');

  // Attach click handlers by id mapping
  const payloads = JSON.parse(localStorage.getItem('scanPayloads') || '{}');
  Array.from(container.querySelectorAll('.result-card')).forEach((el) => {
    const id = el.getAttribute('data-id');
    el.addEventListener('click', () => {
      const payload = payloads[id];
      if (!payload) return showMessage('Scan payload not available.', 'error');
      sessionStorage.setItem('latestScanResult', JSON.stringify(payload));
      window.location.href = 'scan-results.html';
    });
    // hover preview
    el.addEventListener('mouseenter', (ev) => {
      const payload = payloads[id];
      if (!payload) return;
      showScanPreview(payload, el);
    });
    el.addEventListener('mouseleave', () => hideScanPreview());
  });
}

function loadScanResult() {
  const stored = sessionStorage.getItem('latestScanResult');
  if (!stored) return null;
  try {
    return JSON.parse(stored);
  } catch {
    return null;
  }
}

function setResultDisplay(result) {
  if (!result) {
    if (resultSummary) resultSummary.textContent = 'No scan result yet.';
    if (riskBadge) riskBadge.textContent = 'No scan yet';
    if (scanOutput) scanOutput.textContent = 'Run a scan from one of the dedicated pages.';
    return;
  }

  const isAggregate = Array.isArray(result.findings);
  const phoneEntries = isAggregate
    ? result.findings.flatMap(entry => entry.phone ? [entry.phone] : [])
    : result.phone ? [result.phone] : [];
  const spamPhoneCount = phoneEntries.filter(entry => entry.risk?.spam).length;
  const phoneSpamScoreAvg = phoneEntries.length
    ? Math.round(phoneEntries.reduce((sum, entry) => sum + (entry.risk?.spamScore || 0), 0) / phoneEntries.length)
    : null;

  if (resultSummary) {
    const parts = [];
    if (result.mode) parts.push(`<strong>Mode:</strong> ${result.mode.toUpperCase()}`);
    if (isAggregate) {
      parts.push(`<strong>Analyzed:</strong> ${result.totalAnalyzed || result.findings.length} item(s)`);
      parts.push(`<strong>Score:</strong> ${result.riskScore ?? 'N/A'}`);
      if (phoneEntries.length) {
        parts.push(`<strong>Spam signals:</strong> ${spamPhoneCount}/${phoneEntries.length}`);
      }
    } else if (result.phone || result.ip) {
      if (result.phone) {
        parts.push(`<strong>Phone risk:</strong> ${result.phone.risk?.risk || 'Unknown'}`);
        parts.push(`<strong>Spam:</strong> ${result.phone.risk?.spam ? 'Yes' : 'No'}`);
        parts.push(`<strong>Spam score:</strong> ${result.phone.risk?.spamScore ?? 'N/A'}`);
      }
      if (result.ip) {
        const geo = result.ip.geolocation || {};
        parts.push(`<strong>IP risk:</strong> ${result.ip.risk?.risk || 'Unknown'}`);
        parts.push(`<strong>Source:</strong> ${geo.source || 'n/a'}`);
        parts.push(`<strong>Region:</strong> ${geo.country || geo.description || 'n/a'}`);
      }
      if (result.riskScore !== undefined) {
        parts.push(`<strong>Score:</strong> ${result.riskScore}`);
      }
    } else {
      const verdict = result.verdict ? `<strong>Verdict:</strong> ${result.verdict}` : null;
      const category = result.category ? `<strong>Category:</strong> ${result.category}` : null;
      const score = result.riskScore !== undefined ? `<strong>Score:</strong> ${result.riskScore}` : null;
      const indicator = result.topAttack ? `<strong>Top indicator:</strong> ${result.topAttack}` : null;
      [verdict, category, score, indicator].forEach(part => {
        if (part) parts.push(part);
      });
    }
    resultSummary.innerHTML = parts.length ? parts.join(' • ') : 'Result data is available. Review details below.';
  }

  // Ensure raw JSON is visible on the results page for advanced users
  if (scanOutput) scanOutput.style.display = '';

  // Wire download button to persist JSON
  const downloadPageBtn = document.getElementById('downloadResultPageBtn');
  downloadPageBtn?.addEventListener('click', () => {
    const r = loadScanResult();
    if (!r) return showMessage('No result to download.', 'error');
    try {
      const blob = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const name = `phishom_result_${(r.timestamp || Date.now()).toString().replace(/[:\s]/g, '-')}.json`;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      showMessage('Unable to download result.', 'error');
    }
  });
  if (riskBadge) {
    const label = result.verdict || result.category || (result.mode ? `${result.mode.toUpperCase()} RESULT` : 'Result');
    riskBadge.textContent = `${label} (${result.riskScore ?? 'N/A'})`;
  }

  // Render a friendly result card for visual presentation
  const resultCard = document.getElementById('resultCard');
  if (resultCard) {
    if (!result) {
      resultCard.style.display = 'none';
    } else {
      const icon = result.mode === 'screenshot' ? '🖼️' : (result.phone || result.ip) ? '🔎' : '📄';
      const title = result.verdict || result.category || (result.mode ? `${result.mode.toUpperCase()} ANALYSIS` : 'Scan Result');
      const when = result.timestamp ? new Date(result.timestamp).toLocaleString() : '';
      const score = result.riskScore ?? (result.result?.riskScore ?? 'N/A');

      resultCard.innerHTML = `
        <div class="result-icon">${icon}</div>
        <div class="result-body">
          <div class="result-title">${title}</div>
          <div class="result-meta">${when}</div>
          <div class="result-stats">
            <div class="stat-pill">Score: ${score}</div>
            <div class="stat-pill">Mode: ${result.mode || 'general'}</div>
            <div class="stat-pill">Items: ${Array.isArray(result.findings) ? result.findings.length : (result.phone || result.ip ? 1 : 0)}</div>
          </div>
        </div>
      `;
      resultCard.style.display = '';
    }
  }

  if (resultDetails) {
    const detailLines = [];

    if (isAggregate) {
      detailLines.push({ label: 'Total items', value: `${result.totalAnalyzed || result.findings.length}` });
      detailLines.push({ label: 'Average spam score', value: phoneSpamScoreAvg !== null ? `${phoneSpamScoreAvg}` : 'N/A' });
      detailLines.push({ label: 'Spam signals detected', value: `${spamPhoneCount}/${phoneEntries.length}` });
    }

    if (result.phone) {
      detailLines.push({ label: 'Phone input', value: result.phone.input });
      if (result.phone.validation?.formattedNational) {
        detailLines.push({ label: 'Formatted (National)', value: result.phone.validation.formattedNational });
      }
      if (result.phone.validation?.formatted) {
        detailLines.push({ label: 'Formatted (E.164)', value: result.phone.validation.formatted });
      }
      if (result.phone.validation?.countryName) {
        detailLines.push({ label: 'Country', value: result.phone.validation.countryName });
      }
      if (result.phone.validation?.typeDescription) {
        detailLines.push({ label: 'Phone type', value: result.phone.validation.typeDescription });
      }
      if (result.phone.validation?.timezone) {
        detailLines.push({ label: 'Timezone', value: result.phone.validation.timezone });
      }
      detailLines.push({ label: 'Phone risk', value: result.phone.risk?.risk || 'Unknown' });
      detailLines.push({ label: 'Spam', value: result.phone.risk?.spam ? 'Yes' : 'No' });
      detailLines.push({ label: 'Spam score', value: result.phone.risk?.spamScore ?? 'N/A' });
      if (result.phone.risk?.spamReason) {
        detailLines.push({ label: 'Spam reason', value: result.phone.risk.spamReason });
      }
      if (result.phone.risk?.matchedPattern) {
        const mp = result.phone.risk.matchedPattern;
        const mpText = [];
        if (mp.start) mpText.push(`start:${mp.start}`);
        if (mp.last4) mpText.push(`last4:${mp.last4}`);
        if (mp.repetitive) mpText.push('repetitive');
        if (mp.repeatedGroups) mpText.push('repeatedGroups');
        if (mp.length) mpText.push(`length:${mp.length}`);
        detailLines.push({ label: 'Matched pattern', value: mpText.join(', ') });
      }
    }

    if (result.ip) {
      detailLines.push({ label: 'IP input', value: result.ip.input });
      const geo = result.ip.geolocation || {};
      if (geo.location) {
        detailLines.push({ label: 'Location', value: geo.location });
      }
      if (geo.countryName) {
        detailLines.push({ label: 'Country', value: geo.countryName });
      }
      if (geo.city) {
        detailLines.push({ label: 'City', value: geo.city });
      }
      if (geo.region) {
        detailLines.push({ label: 'Region', value: geo.region });
      }
      if (geo.timezone) {
        detailLines.push({ label: 'Timezone', value: geo.timezone });
      }
      if (geo.org) {
        detailLines.push({ label: 'Organization', value: geo.org });
      }
      if (geo.isp) {
        detailLines.push({ label: 'ISP', value: geo.isp });
      }
      if (geo.ll && Array.isArray(geo.ll) && geo.ll.length === 2) {
        detailLines.push({ label: 'Coordinates', value: `${geo.ll[0].toFixed(2)}, ${geo.ll[1].toFixed(2)}` });
      }
      detailLines.push({ label: 'IP type', value: geo.type || 'Unknown' });
      detailLines.push({ label: 'Source', value: geo.source || 'N/A' });
      detailLines.push({ label: 'IP risk', value: result.ip.risk?.risk || 'Unknown' });
      if (result.ip.risk?.reason) {
        detailLines.push({ label: 'Risk reason', value: result.ip.risk.reason });
      }
    }

    if (!isAggregate && !result.phone && !result.ip) {
      if (result.verdict) detailLines.push({ label: 'Verdict', value: result.verdict });
      if (result.category) detailLines.push({ label: 'Category', value: result.category });
      if (result.topAttack) detailLines.push({ label: 'Top indicator', value: result.topAttack });
    }

    if (result.mode === 'screenshot' && result.extracted) {
      detailLines.push({ label: 'Extracted text', value: result.extracted.substring(0, 200) + (result.extracted.length > 200 ? '...' : '') });
    }

    resultDetails.innerHTML = detailLines.length
      ? detailLines.map(item => `<div class="detail-item"><span class="detail-label">${item.label}</span><span class="detail-value">${item.value}</span></div>`).join('')
      : '<div class="detail-item"><span class="detail-value">No additional details available.</span></div>';
  }

  if (scanOutput) {
    scanOutput.textContent = JSON.stringify(result, null, 2);
  }
}

// Show inline result on the current page (no redirect). Includes actions: Open Results page, Download JSON, Dismiss
function showInlineResult(result) {
  if (!result) return;
  saveScanResult(result);

  let container = document.getElementById('inlineResultContainer');
  if (!container) {
    container = document.createElement('div');
    container.id = 'inlineResultContainer';
    container.className = 'inline-result-container';

    // Place the inline result right below the first scan button on the page, if present
    const scanBtn = document.querySelector('button[id^="scan"]');
    if (scanBtn && scanBtn.parentNode) {
      scanBtn.parentNode.insertBefore(container, scanBtn.nextSibling);
    } else {
      // fallback to top of the panel
      const panel = document.querySelector('.panel') || document.body;
      panel.insertBefore(container, panel.firstChild);
    }
  }

  const when = result.timestamp ? new Date(result.timestamp).toLocaleString() : new Date().toLocaleString();
  const score = result.riskScore ?? (result.result?.riskScore ?? 'N/A');
  const items = Array.isArray(result.findings) ? result.findings.length : (result.phone || result.ip ? 1 : 0);
  const title = result.verdict || result.category || (result.mode ? `${result.mode.toUpperCase()} ANALYSIS` : 'Scan Result');
  const icon = result.mode === 'screenshot' ? '🖼️' : (result.phone || result.ip) ? '🔎' : '📄';

  // Build plain-text representation of all parameters
  function flatten(obj, prefix = '') {
    const lines = [];
    if (obj === null || obj === undefined) return lines;
    if (typeof obj !== 'object') {
      lines.push(`${prefix}: ${String(obj)}`);
      return lines;
    }
    if (Array.isArray(obj)) {
      obj.forEach((v, i) => {
        lines.push(...flatten(v, `${prefix}[${i}]`));
      });
      return lines;
    }
    Object.keys(obj).forEach(key => {
      const val = obj[key];
      const next = prefix ? `${prefix}.${key}` : key;
      if (val === null || typeof val !== 'object') {
        lines.push(`${next}: ${String(val)}`);
      } else {
        lines.push(...flatten(val, next));
      }
    });
    return lines;
  }

  const plainLines = flatten(result);

  container.innerHTML = `
    <div class="result-card inline">
      <div class="result-icon">${icon}</div>
      <div class="result-body">
        <div class="result-title">${title}</div>
        <div class="result-meta">${when} • Score: ${score} • Items: ${items}</div>
        <pre class="result-plain">${plainLines.join('\n')}</pre>
        <div class="result-stats" style="margin-top:10px">
          <button id="openResultsBtn" class="file-upload-button">Open Results Page</button>
          <button id="dismissResultBtn" class="file-upload-button">Dismiss</button>
        </div>
      </div>
    </div>
  `;

  // Attach handlers
  const openBtn = document.getElementById('openResultsBtn');
  const downloadBtn = document.getElementById('downloadResultBtn');
  const dismissBtn = document.getElementById('dismissResultBtn');

  openBtn?.addEventListener('click', () => {
    window.location.href = 'scan-results.html';
  });

  // Note: download is intentionally not available in inline card per requirements

  dismissBtn?.addEventListener('click', () => {
    container.remove();
    showMessage('Inline result dismissed.', 'info');
  });

  // Also populate result details area if present on the page
  try {
    setResultDisplay(result);
  } catch (e) {
    // ignore if result area not present on page
  }
}

async function fetchJson(endpoint, payload) {
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    return await response.json();
  } catch (error) {
    return { success: false, error: error.message || 'Network error' };
  }
}

async function refreshDashboard() {
  if (!totalScanned || !phishingDetected || !detectionAccuracy) return;
  try {
    const response = await fetch('/api/dashboard');
    const data = await response.json();
    if (data.success) {
      totalScanned.textContent = data.dashboard.totalEmailsScanned;
      phishingDetected.textContent = data.dashboard.phishingDetected;
      detectionAccuracy.textContent = data.dashboard.detectionAccuracy;
      showMessage('Dashboard metrics loaded.');
    } else {
      showMessage('Unable to load dashboard.', 'error');
    }
  } catch (error) {
    console.warn('Refresh dashboard failed', error);
    showMessage('Unable to load dashboard.', 'error');
  }
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function handleResultResponse(data) {
  if (data?.success) {
    // Save result and show inline on the current page.
    showInlineResult(data.result);
    showMessage('Scan complete. Result shown below; you can open or download it.');
  } else {
    showMessage(data?.error || 'Scan failed.', 'error');
  }
}

async function initPage() {
  activateNavigation();

  if (page === 'dashboard.html' || page === 'dashboard') {
    refreshDashboard();
    // Render recent scan history and wire the time/type search box + controls
    renderScanHistory();
    const scanSearch = document.getElementById('scanTimeSearch');
    scanSearch?.addEventListener('input', (e) => renderScanHistory(e.target.value));
    const sortSelect = document.getElementById('scanSort');
    sortSelect?.addEventListener('change', () => renderScanHistory(scanSearch?.value));
    const clearBtn = document.getElementById('clearHistoryBtn');
    clearBtn?.addEventListener('click', () => {
      if (!confirm('Clear scan history for this session?')) return;
      clearScanHistory();
      localStorage.removeItem('scanPayloads');
      renderScanHistory();
      showToast('Scan history cleared.', 'success', 1800);
    });
    const timeToggle = document.getElementById('timeFormatToggle');
    // initialize toggle state
    timeToggle.checked = !!JSON.parse(localStorage.getItem('timeFormat24') || 'false');
    timeToggle?.addEventListener('change', (e) => {
      localStorage.setItem('timeFormat24', JSON.stringify(!!e.target.checked));
      renderScanHistory(scanSearch?.value);
    });
  }

  if (page === 'scan-email.html' || page === 'scan-email') {
    scanEmailBtn?.addEventListener('click', async () => {
      const rawText = emailText?.value.trim();
      if (!rawText) {
        showMessage('Please enter email text before scanning.', 'error');
        return;
      }
      showMessage('Scanning email content...');
      setButtonLoading(scanEmailBtn, true);
      try {
        const data = await fetchJson('/api/scan-email', { rawText });
        handleResultResponse(data);
      } finally {
        setButtonLoading(scanEmailBtn, false);
      }
    });
  }

  if (page.includes('scan-email-id')) {
    if (!scanEmailIdBtn) {
      console.warn('Scan Email ID button not found');
      return;
    }
    scanEmailIdBtn.addEventListener('click', async () => {
      const email = emailIdInput?.value.trim();
      if (!email || !isValidEmail(email)) {
        showMessage('Please enter a valid email address.', 'error');
        return;
      }
      showMessage('Scanning email ID...');
      setButtonLoading(scanEmailIdBtn, true);
      try {
        const data = await fetchJson('/api/scan-email-address', { email });
        handleResultResponse(data);
      } finally {
        setButtonLoading(scanEmailIdBtn, false);
      }
    });
  }

  if (page === 'scan-url.html' || page === 'scan-url') {
    scanUrlBtn?.addEventListener('click', async () => {
      const url = urlInput?.value.trim();
      if (!url) {
        showMessage('Please enter a URL before scanning.', 'error');
        return;
      }
      if (!url.startsWith('http')) {
        showMessage('Please enter a valid URL starting with http:// or https://', 'error');
        return;
      }
      showMessage('Scanning URL...');
      setButtonLoading(scanUrlBtn, true);
      try {
        const data = await fetchJson('/api/scan-url', { url });
        handleResultResponse(data);
      } finally {
        setButtonLoading(scanUrlBtn, false);
      }
    });
  }

  if (page === 'scan-sms.html' || page === 'scan-sms') {
    scanSmsBtn?.addEventListener('click', async () => {
      const text = smsText?.value.trim();
      if (!text) {
        showMessage('Please enter SMS text before scanning.', 'error');
        return;
      }
      showMessage('Scanning SMS content...');
      setButtonLoading(scanSmsBtn, true);
      try {
        const data = await fetchJson('/api/scan-sms', { text });
        handleResultResponse(data);
      } finally {
        setButtonLoading(scanSmsBtn, false);
      }
    });
  }

  if (page === 'scan-social.html' || page === 'scan-social') {
    scanSocialBtn?.addEventListener('click', async () => {
      const text = socialText?.value.trim();
      if (!text) {
        showMessage('Please enter social content before scanning.', 'error');
        return;
      }
      showMessage('Scanning social content...');
      setButtonLoading(scanSocialBtn, true);
      try {
        const data = await fetchJson('/api/scan-social', { text });
        handleResultResponse(data);
      } finally {
        setButtonLoading(scanSocialBtn, false);
      }
    });
  }

  if (page === 'scan-phone-ip.html' || page === 'scan-phone-ip') {
    const getCurrentMode = () => document.querySelector('input[name="scanMode"]:checked')?.value || 'phone';
    const getCurrentIpType = () => document.querySelector('input[name="ipType"]:checked')?.value || 'public';

    const updateScanMode = () => {
      const mode = getCurrentMode();
      if (mode === 'phone') {
        phoneIpInputLabel.textContent = 'Phone Number';
        phoneIpInput.placeholder = 'Enter one per line:\n+1 555 123 4567';
        phoneIpHelperText.textContent = 'Examples: +1 555 123 4567, (555) 123-4567';
        ipOptions.classList.add('hidden');
      } else {
        phoneIpInputLabel.textContent = 'IP Address';
        phoneIpInput.placeholder = 'Enter one per line:\n8.8.8.8\n10.0.0.1';
        phoneIpHelperText.textContent = 'Examples: 8.8.8.8, 10.0.0.1';
        ipOptions.classList.remove('hidden');
      }
    };

    const isPrivateIp = (ip) => /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(ip.trim());
    const isValidIp = (ip) => /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(ip.trim());

    scanModeRadios.forEach(radio => radio.addEventListener('change', updateScanMode));
    ipTypeRadios.forEach(radio => radio.addEventListener('change', updateScanMode));
    updateScanMode();

    scanPhoneIpBtn?.addEventListener('click', async () => {
      const input = phoneIpInput?.value.trim();
      if (!input) {
        showMessage('Please enter a value before scanning.', 'error');
        return;
      }

      const lines = input.split('\n').map(line => line.trim()).filter(line => line);
      if (lines.length === 0) {
        showMessage('Please enter a value before scanning.', 'error');
        return;
      }

      const mode = getCurrentMode();
      const ipType = getCurrentIpType();
      const results = {
        riskScore: 0,
        findings: [],
        totalAnalyzed: lines.length,
        mode
      };

      showMessage('Analyzing input...');
      setButtonLoading(scanPhoneIpBtn, true);

      try {
        for (const line of lines) {
          if (mode === 'phone') {
            const payload = { phone: line };
            const data = await fetchJson('/api/scan-phone-ip', payload);
            if (data.success && data.result) {
              results.findings.push(data.result);
              results.riskScore += data.result.riskScore || 0;
            }
          } else {
            if (!isValidIp(line)) {
              showMessage(`Invalid IP address: ${line}`, 'error');
              return;
            }
            const lineIsPrivate = isPrivateIp(line);
            if (ipType === 'public' && lineIsPrivate) {
              showMessage(`Expected public IP, but got private IP: ${line}`, 'error');
              return;
            }
            if (ipType === 'private' && !lineIsPrivate) {
              showMessage(`Expected private IP, but got public IP: ${line}`, 'error');
              return;
            }

            const payload = { ip: line };
            const data = await fetchJson('/api/scan-phone-ip', payload);
            if (data.success && data.result) {
              results.findings.push(data.result);
              results.riskScore += data.result.riskScore || 0;
            }
          }
        }

        if (results.findings.length > 0) {
          results.riskScore = Math.floor(results.riskScore / results.findings.length);
          saveScanResult(results);
          handleResultResponse({ success: true, result: results });
        } else {
          showMessage('No valid scan results were produced.', 'error');
        }
      } catch (error) {
        showMessage(error.message || 'Scan failed.', 'error');
      } finally {
        setButtonLoading(scanPhoneIpBtn, false);
      }
    });
  }

  if (page === 'training.html' || page === 'training') {
    simulateBtn?.addEventListener('click', async () => {
      if (!simulationOutput) return;
      showMessage('Generating training sample...');
      const data = await fetchJson('/api/simulate', {});
      if (data.success) {
        simulationOutput.textContent = JSON.stringify(data.email, null, 2);
        showMessage('Training email sample generated.');
      } else {
        showMessage(data.error || 'Simulation failed.', 'error');
      }
    });
  }

  if (page === 'scan-screenshot.html' || page === 'scan-screenshot') {
    const screenshotInput = document.getElementById('screenshotInput');
    const scanScreenshotBtn = document.getElementById('scanScreenshotBtn');
    const fileUploadArea = document.getElementById('fileUploadArea');
    const filePreview = document.getElementById('filePreview');
    const previewImage = document.getElementById('previewImage');
    const clearFileBtn = document.getElementById('clearFileBtn');

    function displayPreview(file) {
      const reader = new FileReader();
      reader.onload = (e) => {
        previewImage.src = e.target.result;
        filePreview.style.display = 'block';
        fileUploadArea.style.display = 'none';
      };
      reader.readAsDataURL(file);
    }

    function clearPreview() {
      previewImage.src = '';
      filePreview.style.display = 'none';
      fileUploadArea.style.display = 'block';
      screenshotInput.value = '';
    }

    // File input change handler
    screenshotInput?.addEventListener('change', (e) => {
      if (e.target.files?.[0]) {
        displayPreview(e.target.files[0]);
      }
    });

    // Drag and drop handlers
    fileUploadArea?.addEventListener('dragover', (e) => {
      e.preventDefault();
      fileUploadArea.classList.add('dragover');
    });

    fileUploadArea?.addEventListener('dragleave', () => {
      fileUploadArea.classList.remove('dragover');
    });

    fileUploadArea?.addEventListener('drop', (e) => {
      e.preventDefault();
      fileUploadArea.classList.remove('dragover');
      if (e.dataTransfer.files?.[0]) {
        screenshotInput.files = e.dataTransfer.files;
        displayPreview(e.dataTransfer.files[0]);
      }
    });

    // Click on upload area to open file picker
    fileUploadArea?.addEventListener('click', () => {
      screenshotInput?.click();
    });

    // Clear file button
    clearFileBtn?.addEventListener('click', (e) => {
      e.stopPropagation();
      clearPreview();
      showMessage('Image cleared.', 'info');
    });

    scanScreenshotBtn?.addEventListener('click', async () => {
      if (!screenshotInput?.files?.[0]) {
        showMessage('Please select an image file.', 'error');
        return;
      }

      const file = screenshotInput.files[0];

      // Validate file size (max 10MB)
      if (file.size > 10 * 1024 * 1024) {
        showMessage('File size exceeds 10MB limit.', 'error');
        return;
      }

      const reader = new FileReader();

      reader.onload = async (e) => {
        try {
          showMessage('Extracting text and analyzing...');
          setButtonLoading(scanScreenshotBtn, true);

          const imageBase64 = e.target.result;
          const data = await fetchJson('/api/scan-screenshot', { imageBase64 });

          if (data.success) {
            const result = {
              mode: 'screenshot',
              screenshot: imageBase64,
              extracted: data.extracted || '',
              result: data.result || {},
              riskScore: data.result?.riskScore || 0,
              verdict: data.result?.verdict || 'Unknown',
              category: data.result?.category || 'Unknown',
              timestamp: new Date().toISOString()
            };

            saveScanResult(result);
            showMessage('Screenshot analyzed successfully. Open Results from the header or sidebar to review.');
          } else {
            showMessage(data.error || 'Screenshot analysis failed.', 'error');
          }
        } catch (error) {
          showMessage(error.message || 'Error processing screenshot.', 'error');
        } finally {
          setButtonLoading(scanScreenshotBtn, false);
        }
      };

      reader.onerror = () => {
        showMessage('Failed to read image file.', 'error');
      };

      reader.readAsDataURL(file);
    });
  }

  if (page === 'scan-results.html' || page === 'scan-results') {
    const result = loadScanResult();
    if (!result) {
      if (resultSummary) resultSummary.textContent = 'No scan results are stored. Run a scan to see the latest report here.';
      if (scanOutput) scanOutput.textContent = 'No output yet.';
      if (riskBadge) riskBadge.textContent = 'No scan recorded';
      showMessage('No scan result found in this session.');
    } else {
      setResultDisplay(result);
      showMessage('Latest scan result loaded.');
    }
    clearResultBtn?.addEventListener('click', () => {
      sessionStorage.removeItem('latestScanResult');
      if (resultSummary) resultSummary.textContent = 'Result cleared. Run another scan to view new results.';
      if (scanOutput) scanOutput.textContent = 'No output yet.';
      if (riskBadge) riskBadge.textContent = 'No scan recorded';
      showMessage('Stored scan result cleared.');
    });
  }
}

initPage();

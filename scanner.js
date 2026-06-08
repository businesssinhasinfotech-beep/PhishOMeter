const { simpleParser } = require('mailparser');
const { maliciousDomains, maliciousUrls, maliciousIps } = require('./threatFeeds');
const Jimp = require('jimp');
const QrCode = require('qrcode-reader');
const Tesseract = require('tesseract.js');
const dns = require('dns').promises;
const { getIpGeolocation, extractIpFromHeaders, analyzeIpRisk } = require('./utils/geoip');
const { extractPhoneNumbers, analyzePhoneRisk } = require('./utils/phonenumbers');
const { analyzeEmailText } = require('./utils/nlpAnalysis');
const { analyzeVisualPhishing } = require('./utils/visualPhishing');

const fetch = globalThis.fetch || (() => {
  const nodeFetch = require('node-fetch');
  return nodeFetch.default || nodeFetch;
})();

const ARYA_AI_KEY = process.env.ARYA_API_KEY || process.env.ARYA_AI_KEY || process.env.ARYA_API_TOKEN;
const ARYA_AI_URL = process.env.ARYA_API_URL || 'https://ping.arya.ai/api/v1/phishing-detection';

async function queryAryaAi(payload = {}) {
  if (!ARYA_AI_KEY) {
    console.warn('Arya.ai API key/token is not configured. URL scanning will skip Arya.ai analysis.');
    return null;
  }

  const requestBody = {
    input_data: payload.input_data ?? payload.url ?? payload.text ?? payload.rawText ?? '',
    input_type: payload.input_type ?? payload.type ?? 'unknown',
    req_id: payload.req_id ?? payload.reqId ?? `scan-${Date.now()}`
  };

  console.log('Arya.ai request:', ARYA_AI_URL, 'input_type:', requestBody.input_type);

  try {
    const response = await fetch(ARYA_AI_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        token: ARYA_AI_KEY,
        Authorization: `Bearer ${ARYA_AI_KEY}`
      },
      body: JSON.stringify(requestBody)
    });

    const rawText = await response.text().catch(() => '');
    if (!response.ok) {
      console.warn('Arya.ai request failed:', response.status, response.statusText, rawText);
      return {
        error: `Arya.ai failed ${response.status} ${response.statusText}`,
        raw: rawText
      };
    }

    let data;
    try {
      data = JSON.parse(rawText);
    } catch {
      console.warn('Arya.ai returned invalid JSON:', rawText);
      return {
        error: 'Arya.ai returned invalid JSON',
        raw: rawText
      };
    }

    return {
      score: Number(data.riskScore ?? data.score ?? data.phishingScore ?? 0),
      verdict: data.verdict || data.label || data.prediction || null,
      details: data.details || data.analysis || data.insights || null,
      raw: data
    };
  } catch (error) {
    console.warn('Arya.ai request error:', error.message);
    return {
      error: error.message,
      raw: null
    };
  }
}

function extractUrls(text = '') {
  const urlRegex = /(https?:\/\/[^\s"'<>]+)/gi;
  const matches = text.match(urlRegex);
  return matches || [];
}

function normalizeDomain(input) {
  try {
    const url = new URL(input.startsWith('http') ? input : `https://${input}`);
    return url.hostname.replace(/^www\./, '').toLowerCase();
  } catch {
    return input.toLowerCase();
  }
}

// DNS-based authentication helpers: SPF, DMARC, DKIM, MX
async function checkSpfRecord(domain) {
  try {
    const texts = await resolveTxtWithFallback(domain);
    const flat = texts.map(r => r.join('')).join('\n');
    const spf = texts.map(r => r.join('')).find(t => t.toLowerCase().startsWith('v=spf1'));
    if (!spf) return { present: false };
    // crude detection of strictness
    const allMatch = spf.match(/\s([~+\-]?all)\b/i)?.[1] || null;
    return { present: true, record: spf, all: allMatch };
  } catch (err) {
    return { present: false, error: err.message };
  }
}

async function checkDmarcRecord(domain) {
  try {
    const dmarcName = `_dmarc.${domain}`;
    const texts = await resolveTxtWithFallback(dmarcName);
    const dmarc = texts.map(r => r.join('')).find(t => t.toLowerCase().startsWith('v=dmarc1'));
    if (!dmarc) return { present: false };
    const policy = dmarc.match(/\bp=([^;\s]+)/i)?.[1] || 'none';
    return { present: true, record: dmarc, policy };
  } catch (err) {
    return { present: false, error: err.message };
  }
}

let mailauth = null;
try {
  mailauth = require('mailauth');
} catch (e) {
  mailauth = null;
}

async function checkDkimForDomain(headers, domain, rawEmail = null) {
  try {
    // If we have mailauth and the raw email, prefer full DKIM verification
    if (mailauth && rawEmail) {
      try {
        // mailauth exposes a verify function that can process raw message
        const res = await mailauth.verify(rawEmail);
        // res.dkim may be an array of results
        const dkimResults = res?.dkim || [];
        const anyPass = dkimResults.some(r => r?.status === 'pass' || r?.result === 'pass');
        return { present: dkimResults.length > 0, verified: anyPass, details: dkimResults };
      } catch (err) {
        // fallback to DNS selector check if full verify failed
      }
    }

    // Try to extract selector from DKIM-Signature header if present
    const raw = headers['dkim-signature'] || headers['DKIM-Signature'] || '';
    const selector = raw.match(/\bs=([^;\s]+)/i)?.[1] || null;
    const d = raw.match(/\bd=([^;\s]+)/i)?.[1] || domain;
    if (!selector) return { present: false };
    const name = `${selector}._domainkey.${d}`;
    const texts = await resolveTxtWithFallback(name);
    const record = texts.map(r => r.join('')).join('\n');
    return { present: !!record, selector, record };
  } catch (err) {
    return { present: false, error: err.message };
  }
}

async function checkMxRecords(domain) {
  try {
    const mx = await resolveMxWithFallback(domain);
    return { present: Array.isArray(mx) && mx.length > 0, records: mx };
  } catch (err) {
    return { present: false, error: err.message };
  }
}

// DNS helpers that fall back to public resolvers when system resolver fails
async function resolveTxtWithFallback(name) {
  try {
    return await dns.resolveTxt(name);
  } catch (err) {
    try {
      const resolver = new dns.Resolver();
      resolver.setServers(["8.8.8.8", "1.1.1.1"]);
      return await resolver.resolveTxt(name);
    } catch (err2) {
      throw err2;
    }
  }
}

async function resolveMxWithFallback(name) {
  try {
    return await dns.resolveMx(name);
  } catch (err) {
    try {
      const resolver = new dns.Resolver();
      resolver.setServers(["8.8.8.8", "1.1.1.1"]);
      return await resolver.resolveMx(name);
    } catch (err2) {
      throw err2;
    }
  }
}

async function checkDomainAuth(domain, headers = {}, rawEmail = null) {
  if (!domain) return {};
  const [spf, dmarc, dkim, mx] = await Promise.all([
    checkSpfRecord(domain),
    checkDmarcRecord(domain),
    checkDkimForDomain(headers, domain, rawEmail),
    checkMxRecords(domain)
  ]);
  return { spf, dmarc, dkim, mx };
}

async function checkUrlReputation(urls) {
  return urls.map((url) => {
    const clean = url.trim();
    const domain = normalizeDomain(clean);
    const score = maliciousUrls.includes(clean) || maliciousDomains.includes(domain) ? 90 : 20;
    return {
      url: clean,
      domain,
      reputation: maliciousUrls.includes(clean) ? 'high-risk' : maliciousDomains.includes(domain) ? 'suspicious' : 'unknown',
      score
    };
  });
}

function parseEmailAddress(email = '') {
  const cleaned = email.trim();
  const parts = cleaned.split('@');
  if (parts.length !== 2) {
    return { local: '', domain: cleaned.toLowerCase() };
  }
  return { local: parts[0].toLowerCase(), domain: parts[1].toLowerCase() };
}

function scanEmailAddressPayload(payload) {
  const email = (payload.email || '').trim();
  const { local, domain } = parseEmailAddress(email);
  const suspiciousPrefixes = ['admin', 'support', 'service', 'account', 'verify', 'update', 'secure', 'billing', 'alert', 'noreply', 'info', 'contact', 'help', 'security'];
  let score = 0;
  const findings = [];

  if (!email || !local || !domain || !domain.includes('.')) {
    findings.push('invalid email format');
    score += 60;
  }

  const domainReputation = maliciousDomains.includes(domain)
    ? 'high-risk'
    : maliciousUrls.some((url) => normalizeDomain(url) === domain)
      ? 'suspicious'
      : 'unknown';

  if (domainReputation === 'high-risk') {
    score += 50;
    findings.push('malicious sender domain');
  } else if (domainReputation === 'suspicious') {
    score += 30;
    findings.push('suspicious sender domain');
  }

  if (suspiciousPrefixes.some((prefix) => local.startsWith(prefix))) {
    findings.push('suspicious local part');
    score += 25;
  }

  if (/\b(?:admin|support|service|account|verify|password|secure|webmaster|noreply|alert|office|help|contact)\b/i.test(local)) {
    findings.push('generic phishing-style alias');
    score += 20;
  }

  if (/[0-9]{3,}/.test(local)) {
    findings.push('numeric local part');
    score += 10;
  }

  if (local.includes('.') && !local.endsWith('.')) {
    findings.push('multi-part local address');
    score += 5;
  }

  if (domain.includes('-')) {
    findings.push('hyphenated domain');
    score += 8;
  }

  if (/\b(?:xyz|top|biz|online|club|site|loan|live|cheap|discount|verify|secure|update|login)\b/i.test(domain)) {
    findings.push('risky domain keywords');
    score += 15;
  }

  if (domain.length > 25) {
    findings.push('long domain name');
    score += 8;
  }

  const riskScore = Math.min(score, 100);

  return {
    email,
    localPart: local,
    domain,
    domainReputation,
    findings,
    riskScore,
    category: getRiskCategory(riskScore),
    topAttack: findings[0] || domainReputation || 'generic'
  };
}

function analyzeHeaders(headers = {}) {
  const spf = headers['received-spf'] || headers['spf'] || '';
  const dkim = headers['dkim-signature'] ? 'pass' : 'missing';
  const dmarc = headers['dmarc-policy'] || headers['authentication-results']?.includes('dmarc=pass') ? 'pass' : 'missing';
  const from = headers.from || '';
  const senderIp = headers['x-originating-ip'] || headers['received']?.match(/\[([0-9.]+)\]/)?.[1] || '';
  const ipReputation = maliciousIps.includes(senderIp) ? 'high-risk' : senderIp ? 'unknown' : 'unknown';
  const scores = [];

  if (!spf || spf.toLowerCase().includes('fail')) scores.push(25);
  if (dkim === 'missing') scores.push(8);
  if (dmarc === 'missing') scores.push(8);
  if (ipReputation === 'high-risk') scores.push(20);

  return {
    spf: spf || 'missing',
    dkim,
    dmarc,
    senderIp: senderIp || 'unknown',
    ipReputation,
    score: Math.min(scores.reduce((sum, num) => sum + num, 0), 100)
  };
}

function analyzeAttachments(attachments = []) {
  const findings = [];
  let score = 0;

  attachments.forEach((attachment) => {
    const name = attachment.filename || 'unknown';
    const lower = name.toLowerCase();
    
    // Double extension detection (e.g., document.pdf.exe)
    const doubleExtMatch = name.match(/\.\w+\.\w+$/);
    if (doubleExtMatch) {
      const extensions = doubleExtMatch[0].split('.');
      if (['.exe', '.dll', '.scr', '.pif', '.bat', '.cmd', '.ps1'].includes('.' + extensions[2])) {
        findings.push({ name, reason: 'Double extension disguise - executable hidden as trusted file', risk: 45 });
        score += 45;
        return;
      }
    }
    
    // Space before extension trick (e.g., "document .pdf.exe")
    if (name.includes(' .')) {
      findings.push({ name, reason: 'Suspicious spacing in filename - obfuscation attempt', risk: 30 });
      score += 30;
    }
    
    if (['.exe', '.dll', '.scr', '.pif'].some((ext) => lower.endsWith(ext))) {
      findings.push({ name, reason: 'Executable disguise', risk: 35 });
      score += 35;
    }
    if (['.docm', '.xlsm', '.pptm'].some((ext) => lower.endsWith(ext))) {
      findings.push({ name, reason: 'Macro-enabled Office file', risk: 30 });
      score += 30;
    }
    if (['.zip', '.rar', '.7z'].some((ext) => lower.endsWith(ext))) {
      findings.push({ name, reason: 'Archive file - password protected archive may be hidden', risk: 20 });
      score += 20;
    }
    if (['.js', '.bat', '.cmd', '.ps1'].some((ext) => lower.endsWith(ext))) {
      findings.push({ name, reason: 'Potential script disguised in attachment', risk: 25 });
      score += 25;
    }
    if (lower.endsWith('.pdf') && attachment.contentType === 'application/octet-stream') {
      findings.push({ name, reason: 'PDF with suspicious content type', risk: 20 });
      score += 20;
    }
  });

  return {
    attachments: findings,
    score: Math.min(score, 100)
  };
}

async function scanQrCodes(buffer) {
  try {
    const image = await Jimp.read(buffer);
    return new Promise((resolve, reject) => {
      const qr = new QrCode();
      qr.callback = (err, value) => {
        if (err) return resolve([]);
        if (!value) return resolve([]);
        resolve([{ text: value.result, url: value.result }]);
      };
      qr.decode(image.bitmap);
    });
  } catch (error) {
    return [];
  }
}

async function extractTextFromImage(buffer) {
  try {
    const { data: { text } } = await Tesseract.recognize(buffer, 'eng');
    return text;
  } catch (error) {
    return '';
  }
}

function detectLanguage(text = '') {
  const lower = text.toLowerCase();
  const bengaliWords = ['সাম্প্রতিক', 'আপনার', 'পাসওয়ার্ড', 'লিঙ্ক', 'আপডেট'];
  const hindiWords = ['आपका', 'पासवर्ड', 'खाता', 'अपडेट', 'सुरक्षित'];
  const englishWords = ['account', 'password', 'login', 'verify', 'urgent'];

  const score = {
    bengali: bengaliWords.filter((word) => lower.includes(word)).length,
    hindi: hindiWords.filter((word) => lower.includes(word)).length,
    english: englishWords.filter((word) => lower.includes(word)).length
  };
  const lang = Object.entries(score).sort((a, b) => b[1] - a[1])[0][0];
  return {
    language: lang,
    scores: score
  };
}

function computeRiskScore(parts) {
  const base = parts.header.score + parts.urlScore + parts.attachment.score + parts.qrScore + parts.languageRisk;
  return Math.min(Math.max(base, 0), 100);
}

function getRiskCategory(score) {
  if (score <= 30) return 'Safe';
  if (score <= 70) return 'Suspicious';
  return 'High Risk';
}

async function scanEmailPayload(payload) {
  const rawText = payload.rawText || '';
  const headers = payload.headers || {};
  const attachments = payload.attachments || [];
  const urls = extractUrls(rawText);
  const urlReputation = await checkUrlReputation(urls);
  const urlScore = urlReputation.reduce((sum, item) => sum + item.score, 0);
  const header = analyzeHeaders(headers);
  const attachment = analyzeAttachments(attachments);
  const qrCodes = payload.screenshot ? await scanQrCodes(Buffer.from(payload.screenshot, 'base64')) : [];
  const qrScore = qrCodes.length > 0 ? 40 : 0;
  const languageResult = detectLanguage(rawText);
  const languageRisk = languageResult.language === 'english' ? 10 : languageResult.language === 'hindi' || languageResult.language === 'bengali' ? 15 : 5;
  const findings = [];
  let dnsRiskAdd = 0;
  const senderDisplayEarly = headers.from || payload.from || '';
  const senderEmailEarly = senderDisplayEarly.match(/<(.+)>/)?.[1] || (senderDisplayEarly.includes('@') ? senderDisplayEarly : '');
  const fromDomainEarly = senderEmailEarly && senderEmailEarly.includes('@') ? normalizeDomain(senderEmailEarly.split('@').pop()) : null;
  try {
    // Build a raw email string if possible to allow DKIM libraries to verify signatures
    const rawEmail = payload.rawEmail || payload.raw || (() => {
      try {
        const hdrLines = Object.entries(headers).map(([k, v]) => `${k}: ${v}`);
        return hdrLines.join('\r\n') + '\r\n\r\n' + rawText;
      } catch { return null; }
    })();

    const authResults = fromDomainEarly ? await checkDomainAuth(fromDomainEarly, headers, rawEmail) : {};
    if (authResults) {
      // Include raw auth details for debugging
      findings.push({ type: 'dns_auth', detail: authResults });

      // DMARC: presence reduces risk. 'none' policy is weaker than 'quarantine'/'reject'.
      if (!authResults.dmarc || !authResults.dmarc.present) {
        dnsRiskAdd += 6; // missing DMARC (reduced)
      } else {
        const policy = (authResults.dmarc.policy || '').toLowerCase();
        if (policy === 'reject') {
          dnsRiskAdd += 0;
        } else if (policy === 'quarantine') {
          dnsRiskAdd += 3;
        } else {
          dnsRiskAdd += 4; // p=none (reduced)
        }
      }

      // SPF: penalize only when absent or clearly permissive.
      if (!authResults.spf || !authResults.spf.present) {
        dnsRiskAdd += 8;
      } else {
        const allFlag = (authResults.spf.all || '').toLowerCase();
        if (allFlag === '-all') {
          dnsRiskAdd += 0;
        } else if (allFlag === '~all' || allFlag === '?all') {
          dnsRiskAdd += 3; // softer
        }
      }

      // DKIM: prefer cryptographic verification. mailauth returns { verified: true }
      if (authResults.dkim) {
        if (authResults.dkim.verified) {
          dnsRiskAdd = Math.max(0, dnsRiskAdd - 10);
          findings.push({ type: 'dkim_verification', detail: authResults.dkim });
        } else if (authResults.dkim.present) {
          dnsRiskAdd += 6; // key present but not verified (reduced)
          findings.push({ type: 'dkim_key_found', detail: authResults.dkim });
        } else {
          dnsRiskAdd += 6; // no DKIM key found (reduced)
          findings.push({ type: 'dkim_missing', detail: authResults.dkim });
        }
      }

      // MX: missing MX is still a strong red flag
      if (!authResults.mx || !authResults.mx.present) {
        dnsRiskAdd += 20;
      }
    }
  } catch (err) {
    findings.push({ type: 'dns_error', detail: err.message });
  }
  
  // NEW: Advanced detection features
  const urgency = detectUrgencyPressure(rawText);
  const phishingPatterns = detectPhishingPatterns(rawText);
  const senderDisplay = headers.from || '';
  const senderEmail = senderDisplay.match(/<(.+)>/)?.[1] || senderDisplay;
  const spoofing = detectSenderSpoofing(senderDisplay, senderEmail);
  const domainTypo = detectTyposquatting(senderEmail.split('@')[1] || '');
  const urlObfuscation = detectUrlObfuscation(urls);

  // NEW: IP Geolocation Analysis
  let ipGeoData = null;
  let ipRiskScore = 0;
  const senderIp = extractIpFromHeaders(headers);
  if (senderIp) {
    ipGeoData = getIpGeolocation(senderIp);
    const ipRisk = analyzeIpRisk(ipGeoData);
    ipRiskScore = ipRisk.score;
    findings.push({ type: 'ip_geolocation', detail: { ip: senderIp, geo: ipGeoData, risk: ipRisk } });
  }

  // NEW: Phone Number Extraction & Analysis
  const phoneNumbers = extractPhoneNumbers(rawText);
  let phoneRiskScore = 0;
  if (phoneNumbers.length > 0) {
    const invalidPhones = phoneNumbers.filter(p => !p.valid);
    const suspiciousPhones = phoneNumbers.filter(p => p.valid);
    
    if (invalidPhones.length > 0) {
      phoneRiskScore += invalidPhones.length * 15;
    }
    
    suspiciousPhones.forEach(phone => {
      const phoneRisk = analyzePhoneRisk(phone.raw);
      phoneRiskScore += phoneRisk.score;
    });
    
    findings.push({ type: 'phone_analysis', detail: { count: phoneNumbers.length, invalid: invalidPhones.length, phoneNumbers } });
  }

  // NEW: NLP Text Analysis
  const nlpAnalysis = analyzeEmailText(rawText);
  findings.push({ type: 'nlp_analysis', detail: nlpAnalysis });

  const localScore = computeRiskScore({ header, urlScore, attachment, qrScore, languageRisk });
  const advancedRiskScore = urgency.riskScore + phishingPatterns.riskScore + spoofing.riskScore + domainTypo.riskScore + urlObfuscation.riskScore + nlpAnalysis.nlpRiskScore;
  const riskScore = Math.min(localScore + Math.floor(advancedRiskScore / 3) + dnsRiskAdd + Math.floor((ipRiskScore + phoneRiskScore) / 2), 100);

  return {
    rawText,
    urls: urlReputation,
    header,
    attachment,
    findings,
    qrCodes,
    language: languageResult,
    urgency,
    phishingPatterns,
    senderSpoofing: spoofing,
    typosquatting: domainTypo,
    urlObfuscation,
    ipGeolocation: ipGeoData,
    phoneNumbers,
    nlpAnalysis,
    riskScore,
    category: getRiskCategory(riskScore),
    topAttack: urlReputation.find((item) => item.score >= 90)?.url || phishingPatterns.patterns[0] || spoofing.details[0] || attachment.attachments[0]?.name || 'generic'
  };
}

async function scanSmsPayload(payload) {
  const rawText = payload.text || payload.message || '';
  const urls = extractUrls(rawText);
  const urlReputation = await checkUrlReputation(urls);
  const languageResult = detectLanguage(rawText);
  
  // NEW: Advanced detection for SMS
  const urgency = detectUrgencyPressure(rawText);
  const phishingPatterns = detectPhishingPatterns(rawText);
  const urlObfuscation = detectUrlObfuscation(urls);
  
  const baseScore = urlReputation.reduce((sum, item) => sum + item.score, 0) + (languageResult.language !== 'english' ? 10 : 5);
  const advancedScore = urgency.riskScore + phishingPatterns.riskScore + urlObfuscation.riskScore;
  const riskScore = Math.min(baseScore + Math.floor(advancedScore / 2), 100);
  
  return {
    rawText,
    urls: urlReputation,
    language: languageResult,
    urgency,
    phishingPatterns,
    urlObfuscation,
    riskScore,
    category: getRiskCategory(riskScore),
    topAttack: phishingPatterns.patterns[0] || urgency.keywords[0] || urlReputation.find((item) => item.score >= 90)?.url || 'suspicious pattern'
  };
}

async function scanSocialPayload(payload) {
  const rawText = payload.text || payload.message || '';
  const urls = extractUrls(rawText);
  const urlReputation = await checkUrlReputation(urls);
  
  // NEW: Advanced detection for social media
  const urgency = detectUrgencyPressure(rawText);
  const phishingPatterns = detectPhishingPatterns(rawText);
  const urlObfuscation = detectUrlObfuscation(urls);
   
  const baseScore = urlReputation.reduce((sum, item) => sum + item.score, 0) + 10;
  const advancedScore = urgency.riskScore + phishingPatterns.riskScore + urlObfuscation.riskScore;
  const riskScore = Math.min(baseScore + Math.floor(advancedScore / 2), 100);
   
  return {
    rawText,
    urls: urlReputation,
    urgency,
    phishingPatterns,
    urlObfuscation,
  };
}

function simulatePhishingEmail(options = {}) {
  const subject = options.subject || 'Important Account Update Required';
  const brand = options.brand || 'Your Bank';
  const template = `From: ${brand} <support@${brand.replace(/\s+/g, '').toLowerCase()}.secure.com>\nSubject: ${subject}\n\nDear Customer,\n\nWe detected unusual activity on your account. Please verify your identity immediately by visiting the link below:\n\nhttps://verify-account.net/login\n\nFailure to verify may result in account suspension.\n\nSincerely,\n${brand} Security Team`;
  return {
    subject,
    body: template,
    tags: ['training', 'phishing-simulation'],
    generatedAt: new Date().toISOString()
  };
}

function detectUrgencyPressure(text = '') {
  const lower = text.toLowerCase();
  const urgencyKeywords = [
    'immediately', 'urgent', 'act now', 'asap', 'confirm now', 'verify immediately',
    'update required', 'action required', 'verify your account', 'confirm identity',
    'limited time', 'expires', 'deadline', 'click here', 'click now',
    'suspended', 'locked', 'disabled', 'restricted', 'risk of', 'will be',
    'must update', 'must confirm', 'unusual activity', 'suspicious activity'
  ];
  
  const detected = urgencyKeywords.filter(keyword => lower.includes(keyword));
  const riskScore = Math.min(detected.length * 8, 40);
  return {
    detected: detected.length > 0,
    keywords: detected,
    riskScore
  };
}

function detectPhishingPatterns(text = '') {
  const lower = text.toLowerCase();
  const phishingPhrases = [
    'verify your account', 'confirm your identity', 'update your payment',
    'reset your password', 'confirm password', 'reactivate account',
    'validate information', 'click to confirm', 'authenticate yourself',
    'security alert', 'unusual access', 'unauthorized access',
    'winning prize', 'claim reward', 'inheritance waiting',
    'paypal', 'amazon', 'apple id', 'microsoft', 'google',
    'tax refund', 'bonus payment', 'congratulations'
  ];
  
  const detected = phishingPhrases.filter(phrase => lower.includes(phrase));
  const riskScore = Math.min(detected.length * 7, 35);
  
  return {
    detected: detected.length > 0,
    patterns: detected,
    riskScore
  };
}

function detectSenderSpoofing(displayName = '', senderEmail = '') {
  if (!displayName || !senderEmail) return { spoofing: false, riskScore: 0, details: [] };
  
  const displayLower = displayName.toLowerCase();
  const emailDomain = senderEmail.split('@')[1]?.toLowerCase() || '';
  const details = [];
  let riskScore = 0;
  
  // Check if display name contains legitimate brand names but domain is different
  const brands = ['apple', 'amazon', 'microsoft', 'google', 'paypal', 'bank', 'visa', 'mastercard', 'facebook', 'instagram', 'twitter', 'linkedin'];
  const brandInDisplay = brands.find(brand => displayLower.includes(brand));
  
  if (brandInDisplay && emailDomain && !emailDomain.includes(brandInDisplay)) {
    details.push(`Display name claims "${brandInDisplay}" but domain is "${emailDomain}"`);
    riskScore += 35;
  }
  
  // Check for generic vs legitimate domain mismatch
  if (displayLower !== displayName && (emailDomain.includes('gmail') || emailDomain.includes('yahoo') || emailDomain.includes('outlook'))) {
    if (displayLower.includes('bank') || displayLower.includes('company') || displayLower.includes('support')) {
      details.push('Generic display name with free email provider');
      riskScore += 25;
    }
  }
  
  return {
    spoofing: riskScore > 0,
    riskScore: Math.min(riskScore, 40),
    details
  };
}

function detectTyposquatting(domain = '') {
  if (!domain) return { typosquatting: false, riskScore: 0, similar: [] };
  
  const legitimateDomains = [
    'google.com', 'amazon.com', 'apple.com', 'microsoft.com', 'paypal.com',
    'facebook.com', 'twitter.com', 'instagram.com', 'linkedin.com', 'netflix.com',
    'spotify.com', 'uber.com', 'airbnb.com', 'ebay.com', 'walmart.com'
  ];
  
  const lower = domain.toLowerCase();
  const similar = [];
  
  legitimateDomains.forEach(legit => {
    const legitBase = legit.split('.')[0];
    const checkBase = lower.split('.')[0];
    
    // Check for character substitution (1 to 2 character differences)
    if (checkBase.length === legitBase.length) {
      let diff = 0;
      for (let i = 0; i < checkBase.length; i++) {
        if (checkBase[i] !== legitBase[i]) diff++;
      }
      if (diff === 1 || diff === 2) {
        similar.push({ legitimate: legit, suspicious: domain, differences: diff });
      }
    }
  });
  
  const riskScore = similar.length > 0 ? Math.min(similar.length * 25, 45) : 0;
  
  return {
    typosquatting: similar.length > 0,
    riskScore,
    similar
  };
}

function detectUrlObfuscation(urls = []) {
  const findings = [];
  let riskScore = 0;
  
  urls.forEach(url => {
    const lower = url.toLowerCase();
    
    // IP-based URL (e.g., http://192.168.1.1)
    if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
      findings.push({ url, type: 'IP-based URL', risk: 30 });
      riskScore += 30;
    }
    
    // Punycode/internationalized domain
    if (url.includes('xn--')) {
      findings.push({ url, type: 'Punycode encoding (internationalized domain)', risk: 25 });
      riskScore += 25;
    }
    
    // Very long URL with obfuscation
    if (url.length > 100) {
      findings.push({ url: url.substring(0, 50) + '...', type: 'Suspiciously long URL', risk: 15 });
      riskScore += 15;
    }
    
    // URL with @ symbol (can hide actual domain)
    if (url.includes('@')) {
      findings.push({ url, type: 'URL contains @ symbol (domain masking)', risk: 30 });
      riskScore += 30;
    }
    
    // URL with multiple subdomain levels
    const hostMatch = url.match(/https?:\/\/([^\/]+)/);
    if (hostMatch) {
      const subdomainCount = (hostMatch[1].match(/\./g) || []).length;
      if (subdomainCount > 3) {
        findings.push({ url, type: 'Excessive subdomain levels (obfuscation)', risk: 20 });
        riskScore += 20;
      }
    }
  });
  
  return {
    findings,
    riskScore: Math.min(riskScore, 40)
  };
}

async function scanUrlPayload(payload) {
  const url = (payload.url || '').trim();
  
  if (!url || !url.startsWith('http')) {
    return {
      url,
      riskScore: 100,
      category: 'High Risk',
      topAttack: 'Invalid or malformed URL',
      verdict: 'FAKE',
      findings: [{ issue: 'Invalid or missing URL format', severity: 'critical' }]
    };
  }
  
  const urlObfuscation = detectUrlObfuscation([url]);
  const domain = url.split('/')[2]?.toLowerCase() || '';
  const domainTypo = detectTyposquatting(domain);
  const urgency = detectUrgencyPressure(url);
  const phishingPatterns = detectPhishingPatterns(url);
  const aryaAi = await queryAryaAi({ type: 'url', url, domain });
  
  const urlReputation = await checkUrlReputation([url]);
  const reputationScore = urlReputation[0]?.score || 0;
  
  let baseScore = reputationScore;
  const findings = [];
  
  if (urlObfuscation.findings.length > 0) {
    baseScore += urlObfuscation.riskScore;
    urlObfuscation.findings.forEach(f => {
      findings.push({ issue: f.type, severity: 'high', detail: f.url });
    });
  }
  
  if (domainTypo.typosquatting) {
    baseScore += domainTypo.riskScore;
    domainTypo.similar.forEach(s => {
      findings.push({ issue: 'Typosquatting detected', severity: 'high', detail: `Mimics: ${s.legitimate}` });
    });
  }
  
  if (urgency.detected) {
    baseScore += urgency.riskScore;
    findings.push({ issue: 'Urgency pressure language detected', severity: 'medium', detail: urgency.keywords.join(', ') });
  }
  
  if (phishingPatterns.detected) {
    baseScore += phishingPatterns.riskScore;
    findings.push({ issue: 'Phishing patterns detected', severity: 'high', detail: phishingPatterns.patterns.join(', ') });
  }
  
  if (aryaAi?.score) {
    const aryaScore = Math.floor(Math.max(Math.min(aryaAi.score, 100), 0) * 0.35);
    baseScore += aryaScore;
    findings.push({ issue: 'Arya.ai signal', severity: 'high', detail: aryaAi.verdict || `Score ${aryaAi.score}` });
  }
  
  // Check domain legitimacy
  if (maliciousDomains.includes(domain)) {
    baseScore += 50;
    findings.push({ issue: 'Domain in malicious database', severity: 'critical' });
  } else if (maliciousUrls.includes(url)) {
    baseScore += 60;
    findings.push({ issue: 'URL in malicious database', severity: 'critical' });
  }
  
  const riskScore = Math.min(baseScore, 100);
  const verdict = riskScore >= 70 ? 'FAKE' : riskScore >= 31 ? 'SUSPICIOUS' : 'REAL';
  
  return {
    url,
    domain,
    urlReputation: urlReputation[0] || { reputation: 'unknown', score: 0 },
    urlObfuscation,
    typosquatting: domainTypo,
    urgency,
    phishingPatterns,
    aryaAi,
    aryaApiAttempted: Boolean(ARYA_AI_KEY),
    aryaApiUrl: ARYA_AI_URL,
    aryaApiError: aryaAi?.error || null,
    findings,
    riskScore,
    category: getRiskCategory(riskScore),
    verdict,
    topAttack: findings[0]?.issue || urlReputation[0]?.reputation || 'generic'
  };
}

function getDashboardStats(stats) {
  return {
    totalEmailsScanned: stats.totalScanned,
    phishingDetected: stats.phishingDetected,
    topAttackTypes: stats.topAttackTypes,
    detectionAccuracy: `${stats.totalScanned > 0 ? Math.round(((stats.totalScanned - stats.phishingDetected) / stats.totalScanned) * 100) : 0}%`
  };
}

module.exports = {
  scanEmailPayload,
  scanEmailAddressPayload,
  scanUrlPayload,
  extractTextFromImage,
  simulatePhishingEmail,
  scanSmsPayload,
  scanSocialPayload,
  getDashboardStats
};

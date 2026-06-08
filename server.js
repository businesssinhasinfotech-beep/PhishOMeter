const express = require('express');
const path = require('path');
const cors = require('cors');
const formidable = require('formidable');
const fs = require('fs');

function loadDotEnvFile() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  const contents = fs.readFileSync(envPath, 'utf8');
  contents.split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const equalIndex = trimmed.indexOf('=');
    if (equalIndex === -1) return;
    const key = trimmed.slice(0, equalIndex).trim();
    let value = trimmed.slice(equalIndex + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (!process.env[key]) {
      process.env[key] = value;
    }
  });
}

loadDotEnvFile();
const { scanEmailPayload, scanEmailAddressPayload, scanUrlPayload, extractTextFromImage, simulatePhishingEmail, scanSmsPayload, scanSocialPayload, getDashboardStats } = require('./scanner');
const { analyzeVisualPhishing } = require('./utils/visualPhishing');
const { getIpGeolocation, analyzeIpRisk } = require('./utils/geoip');
const { validatePhoneNumber, analyzePhoneRisk } = require('./utils/phonenumbers');

const app = express();
app.use(cors());
app.use(express.json({ limit: '20mb' }));
app.use(express.urlencoded({ extended: true, limit: '20mb' }));
app.use(express.static(path.join(__dirname, 'frontend')));

let stats = {
  totalScanned: 0,
  phishingDetected: 0,
  topAttackTypes: {},
  accuracy: 0,
  scans: []
};

app.post('/api/scan-email', async (req, res) => {
  try {
    const payload = req.body;
    const result = await scanEmailPayload(payload);
    stats.totalScanned += 1;
    if (result.riskScore >= 31) {
      stats.phishingDetected += 1;
      stats.topAttackTypes[result.topAttack || 'generic'] = (stats.topAttackTypes[result.topAttack || 'generic'] || 0) + 1;
    }
    stats.scans.unshift({ type: 'email', score: result.riskScore, topAttack: result.topAttack, timestamp: new Date().toISOString() });
    res.json({ success: true, result, dashboard: getDashboardStats(stats) });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-email-address', async (req, res) => {
  try {
    const payload = req.body;
    const result = await scanEmailAddressPayload(payload);
    stats.totalScanned += 1;
    if (result.riskScore >= 31) {
      stats.phishingDetected += 1;
      stats.topAttackTypes[result.topAttack || 'generic'] = (stats.topAttackTypes[result.topAttack || 'generic'] || 0) + 1;
    }
    stats.scans.unshift({ type: 'email-id', score: result.riskScore, topAttack: result.topAttack, timestamp: new Date().toISOString() });
    res.json({ success: true, result, dashboard: getDashboardStats(stats) });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-url', async (req, res) => {
  try {
    const payload = req.body;
    console.log('Received /api/scan-url request for URL:', payload.url);
    const result = await scanUrlPayload(payload);
    stats.totalScanned += 1;
    if (result.riskScore >= 31) {
      stats.phishingDetected += 1;
      stats.topAttackTypes[result.topAttack || 'generic'] = (stats.topAttackTypes[result.topAttack || 'generic'] || 0) + 1;
    }
    stats.scans.unshift({ type: 'url', score: result.riskScore, topAttack: result.topAttack, timestamp: new Date().toISOString() });
    res.json({ success: true, result, dashboard: getDashboardStats(stats) });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-screenshot', async (req, res) => {
  try {
    const { imageBase64 } = req.body;
    if (!imageBase64) {
      return res.status(400).json({ success: false, error: 'Missing imageBase64' });
    }
    const buffer = Buffer.from(imageBase64.replace(/^data:image\/\w+;base64,/, ''), 'base64');
    const extracted = await extractTextFromImage(buffer);
    const result = await scanEmailPayload({ rawText: extracted });
    res.json({ success: true, extracted, result });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-sms', async (req, res) => {
  try {
    const payload = req.body;
    const result = await scanSmsPayload(payload);
    res.json({ success: true, result });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-social', async (req, res) => {
  try {
    const payload = req.body;
    const result = await scanSocialPayload(payload);
    res.json({ success: true, result });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-visual-phishing', async (req, res) => {
  try {
    const { url } = req.body;
    if (!url) {
      return res.status(400).json({ success: false, error: 'URL is required' });
    }
    const result = await analyzeVisualPhishing(url);
    stats.totalScanned += 1;
    if (result.success && result.verdict === 'PHISHING') {
      stats.phishingDetected += 1;
    }
    res.json({ success: true, result });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post('/api/scan-phone-ip', async (req, res) => {
  try {
    const { phone, ip } = req.body;
    if (!phone && !ip) {
      return res.status(400).json({ success: false, error: 'Phone number or IP address is required' });
    }

    const result = { riskScore: 0, summary: 'Analysis complete.' };

    // Phone analysis
    if (phone) {
      const phoneValidation = validatePhoneNumber(phone);
      const phoneRisk = analyzePhoneRisk(phone);
      result.phone = {
        input: phone,
        validation: phoneValidation,
        risk: phoneRisk,
        riskScore: phoneRisk.score
      };
      result.riskScore += phoneRisk.score;
    }

    // IP analysis
    if (ip) {
      const geoData = await getIpGeolocation(ip);
      const ipRisk = analyzeIpRisk(geoData);
      result.ip = {
        input: ip,
        geolocation: geoData,
        risk: ipRisk,
        riskScore: ipRisk.score
      };
      result.riskScore += ipRisk.score;
    }

    // Average risk if both provided
    if (phone && ip) {
      result.riskScore = Math.floor(result.riskScore / 2);
      result.summary = 'Both phone and IP analyzed. Risk scores averaged.';
    }

    stats.totalScanned += 1;
    if (result.riskScore >= 31) {
      stats.phishingDetected += 1;
    }

    res.json({ success: true, result });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.get('/api/dashboard', (req, res) => {
  res.json({ success: true, dashboard: getDashboardStats(stats) });
});

app.post('/api/simulate', (req, res) => {
  const email = simulatePhishingEmail(req.body);
  res.json({ success: true, email });
});

app.get('/api/health', (req, res) => {
  res.json({ success: true, status: 'healthy' });
});

app.listen(4000, () => {
  console.log('PhishOMeter backend running on http://localhost:4000');
});

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs').promises;

// Screenshots directory
const screenshotsDir = path.join(__dirname, '..', 'screenshots');

async function ensureScreenshotsDir() {
  try {
    await fs.mkdir(screenshotsDir, { recursive: true });
  } catch (err) {
    console.warn('Could not create screenshots directory:', err.message);
  }
}

async function captureScreenshot(url, options = {}) {
  const {
    timeout = 15000,
    viewportWidth = 1280,
    viewportHeight = 800,
    waitUntil = 'networkidle'
  } = options;

  let browser;
  try {
    await ensureScreenshotsDir();
    
    // Launch browser
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage({
      viewport: { width: viewportWidth, height: viewportHeight }
    });

    // Navigate to URL with timeout
    await page.goto(url, { waitUntil, timeout });

    // Generate filename
    const timestamp = Date.now();
    const sanitizedUrl = url.replace(/[^a-z0-9]/gi, '_').substring(0, 50);
    const filename = `${sanitizedUrl}_${timestamp}.png`;
    const filepath = path.join(screenshotsDir, filename);

    // Take screenshot
    await page.screenshot({ path: filepath, fullPage: false });

    console.log(`[Visual Phishing] Screenshot captured: ${filepath}`);
    return {
      success: true,
      filepath,
      filename,
      url,
      timestamp
    };
  } catch (err) {
    console.error(`[Visual Phishing] Screenshot error for ${url}:`, err.message);
    return {
      success: false,
      error: err.message,
      url
    };
  } finally {
    if (browser) await browser.close();
  }
}

async function detectLogosYolov8(imagePath) {
  // TODO: Integrate YOLOv8 for logo detection
  // This requires either:
  // 1. Python subprocess call to ultralytics
  // 2. Node.js TensorFlow.js with pre-trained model
  // 3. External API call
  // For now, return stub
  
  console.warn('[Visual Phishing] YOLOv8 integration not yet implemented. Using stub.');
  return {
    detected: false,
    logos: [],
    note: 'YOLOv8 logo detection requires Python integration or TensorFlow.js model'
  };
}

async function detectBrandMismatch(url, detectedLogos = []) {
  if (!detectedLogos || detectedLogos.length === 0) {
    return { mismatch: false, logos: [] };
  }

  // Extract domain from URL
  try {
    const urlObj = new URL(url);
    const hostname = urlObj.hostname.toLowerCase();
    const parts = hostname.split('.');
    const mainDomain = parts[parts.length - 2]; // e.g., 'example' from 'example.com'

    const mismatches = detectedLogos.filter(logo => {
      const logoLower = logo.toLowerCase();
      return !hostname.includes(logoLower) && !mainDomain.includes(logoLower);
    });

    return {
      mismatch: mismatches.length > 0,
      url,
      mainDomain,
      detectedLogos,
      mismatchedLogos: mismatches,
      riskScore: mismatches.length > 0 ? 85 : 0
    };
  } catch (err) {
    return { error: err.message, mismatch: false };
  }
}

async function analyzeVisualPhishing(url, options = {}) {
  try {
    // Step 1: Capture screenshot
    const screenshot = await captureScreenshot(url, options);
    if (!screenshot.success) {
      return {
        success: false,
        error: screenshot.error,
        url
      };
    }

    // Step 2: Detect logos (stub for now)
    const logoDetection = await detectLogosYolov8(screenshot.filepath);

    // Step 3: Check for brand mismatch
    const mismatchAnalysis = await detectBrandMismatch(url, logoDetection.logos || []);

    return {
      success: true,
      url,
      screenshot: screenshot.filename,
      logoDetection,
      brandMismatch: mismatchAnalysis,
      riskScore: mismatchAnalysis.riskScore || 0,
      verdict: mismatchAnalysis.mismatch ? 'PHISHING' : 'CLEAN'
    };
  } catch (err) {
    console.error('[Visual Phishing] Analysis error:', err.message);
    return {
      success: false,
      error: err.message,
      url
    };
  }
}

module.exports = {
  captureScreenshot,
  detectLogosYolov8,
  detectBrandMismatch,
  analyzeVisualPhishing
};

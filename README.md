# PhishOMeter

PhishOMeter is a phishing detection website built as the primary product. The main focus is a web dashboard for email, SMS, screenshot OCR, and social phishing analysis. The Chrome extension is available as an optional add-on but is not the main focus.

## Features

- Web-based phishing dashboard for quick analysis
- Email header analysis: SPF, DKIM, DMARC, sender IP reputation
- URL reputation checking against threat feeds
- Attachment scanning for risky extensions, macro-enabled documents, password-protected archives, disguised executables
- QR code extraction from images and URL threat analysis
- Multilanguage phishing detection: English, Bengali, Hindi
- Screenshot OCR scanning for email content
- SMS and social media phishing detection
- User dashboard with scan statistics and risk categories
- Phishing simulation module for training

## Website First

The website provides:

- main scan interface for email text and uploaded screenshots
- SMS and social message phishing scanning
- risk score legend and dashboard statistics
- phishing simulation for training

The Chrome extension is optional and only intended to complement the main website.

## Setup

1. Install dependencies:

```bash
cd c:\PhishOMeter
npm install
```

2. Start the backend and frontend server:

```bash
npm start
```

3. Open `http://localhost:4000` in your browser.

4. Load the Chrome extension:
   - Open `chrome://extensions`
   - Enable Developer mode
   - Load unpacked extension and select `c:\PhishOMeter\extension`

## API

- `POST /api/scan-email`
- `POST /api/scan-screenshot`
- `POST /api/scan-sms`
- `POST /api/scan-social`
- `POST /api/simulate`
- `GET /api/dashboard`

## Notes

This project is scaffolded with heuristic detection and sample threat feeds. For production, integrate real threat intelligence APIs, DNS-based SPF/DKIM/DMARC validation services, and hardened OCR.

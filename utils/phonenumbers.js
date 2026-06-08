const { parsePhoneNumber, isValidPhoneNumber, formatPhoneNumber } = require('libphonenumber-js');

// Country code to name mapping
const countryNames = {
  'US': 'United States', 'GB': 'United Kingdom', 'CA': 'Canada', 'AU': 'Australia',
  'DE': 'Germany', 'FR': 'France', 'IT': 'Italy', 'ES': 'Spain', 'NL': 'Netherlands',
  'SE': 'Sweden', 'NO': 'Norway', 'DK': 'Denmark', 'FI': 'Finland', 'PL': 'Poland',
  'RU': 'Russia', 'CN': 'China', 'IN': 'India', 'JP': 'Japan', 'BR': 'Brazil',
  'MX': 'Mexico', 'ZA': 'South Africa', 'NZ': 'New Zealand', 'SG': 'Singapore',
  'HK': 'Hong Kong', 'KR': 'South Korea', 'TH': 'Thailand', 'VN': 'Vietnam'
};

// Timezone mapping by country code
const countryTimezones = {
  'US': 'America/New_York', 'GB': 'Europe/London', 'CA': 'America/Toronto', 'AU': 'Australia/Sydney',
  'DE': 'Europe/Berlin', 'FR': 'Europe/Paris', 'IT': 'Europe/Rome', 'ES': 'Europe/Madrid',
  'JP': 'Asia/Tokyo', 'CN': 'Asia/Shanghai', 'IN': 'Asia/Kolkata', 'BR': 'America/Sao_Paulo'
};

// Phone type descriptions
const phoneTypeDescriptions = {
  'FIXED_LINE': 'Landline',
  'MOBILE': 'Mobile/Cellular',
  'FIXED_LINE_OR_MOBILE': 'Fixed or Mobile',
  'TOLL_FREE': 'Toll-Free',
  'PREMIUM_RATE': 'Premium Rate',
  'SHARED_COST': 'Shared Cost',
  'VOIP': 'VoIP',
  'PERSONAL_NUMBER': 'Personal Number',
  'PAGER': 'Pager',
  'UAN': 'UAN',
  'VOICEMAIL': 'Voicemail',
  'UNKNOWN': 'Unknown'
};

function validatePhoneNumber(phoneStr, regionCode = 'US') {
  if (!phoneStr || typeof phoneStr !== 'string') {
    return { valid: false, error: 'Invalid phone string' };
  }

  try {
    // Try parsing with region code
    const parsed = parsePhoneNumber(phoneStr, regionCode);
    if (!parsed) {
      return { valid: false, error: 'Unable to parse phone number' };
    }

    const isValid = typeof parsed.isValid === 'function' ? parsed.isValid() : isValidPhoneNumber(phoneStr, regionCode);
    // Attempt to capture national-format digits for better heuristic matching
    let nationalDigits = null;
    try {
      nationalDigits = typeof parsed.format === 'function' ? parsed.format('NATIONAL').replace(/\D/g, '') : null;
    } catch (e) {
      nationalDigits = null;
    }

    const country = parsed.country || null;
    const rawType = parsed.getType ? parsed.getType() : 'UNKNOWN';
    const typeDescription = phoneTypeDescriptions[rawType] || 'Unknown';
    const countryName = countryNames[country] || country || 'Unknown';
    const timezone = countryTimezones[country] || 'UTC';

    return {
      valid: isValid,
      number: phoneStr,
      formatted: typeof parsed.format === 'function' ? parsed.format('E.164') : phoneStr,
      formattedNational: typeof parsed.format === 'function' ? parsed.format('NATIONAL') : phoneStr,
      country: country,
      countryName: countryName,
      type: rawType,
      typeDescription: typeDescription,
      timezone: timezone,
      isPossible: typeof parsed.isPossible === 'function' ? parsed.isPossible() : true,
      nationalNumber: nationalDigits
    };
  } catch (err) {
    return { valid: false, error: err.message };
  }
}

function extractPhoneNumbers(text = '') {
  if (!text || typeof text !== 'string') return [];

  // Simple regex to find potential phone numbers in various formats
  const phoneRegex = /(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}|\+\d{1,15}(?:\s\d+)*/g;
  const matches = text.match(phoneRegex) || [];
  
  return matches.map(phone => {
    const validated = validatePhoneNumber(phone.trim());
    return {
      raw: phone.trim(),
      ...validated
    };
  });
}

function analyzePhoneRisk(phoneStr, regionCode = 'US') {
  const validation = validatePhoneNumber(phoneStr, regionCode);
  const digits = phoneStr.replace(/\D/g, '');
  // Load configurable patterns from config/phone_patterns.json when available
  let suspiciousStartCodes = [];
  let suspiciousLast4 = [];
  try {
    const patterns = require('../config/phone_patterns.json');
    suspiciousStartCodes = Array.isArray(patterns.startCodes) ? patterns.startCodes.map(String) : [];
    suspiciousLast4 = Array.isArray(patterns.last4) ? patterns.last4.map(String) : [];
  } catch (e) {
    // fallback to sensible defaults if config is missing
    suspiciousStartCodes = ['900','976','1900','888','877','855','844','833','822','700','1800','800'];
    suspiciousLast4 = ['0000','1111','1234','7777','8888','9999','5555','4321','6666','1212'];
  }

  // Normalize national digits when possible (strip country code like leading '1')
  const nationalDigits = validation && validation.nationalNumber
    ? String(validation.nationalNumber)
    : (digits.length === 11 && digits.startsWith('1') ? digits.slice(1) : digits);

  const repetitive = /^(\d)\1+$/.test(digits);
  const repeatedGroups = /(.{2,4})\1/.test(digits);
  const sequentialAsc = /(0123|1234|2345|3456|4567|5678|6789)/.test(digits);
  const sequentialDesc = /(9876|8765|7654|6543|5432|4321|3210)/.test(digits);
  const shortOrLong = digits.length < 10 || digits.length > 15;

  // Fallback handling for numbers that fail libphonenumber validation:
  // if they don't match suspicious patterns and look like a normal national number, treat as low-risk.
  if (!validation.valid) {
    const fallbackMatchedStart = suspiciousStartCodes.some(p => String(nationalDigits).startsWith(String(p)));
    const fallbackMatchedLast4 = digits.length >= 4 && suspiciousLast4.includes(digits.slice(-4));
    if (repetitive || fallbackMatchedStart || fallbackMatchedLast4 || shortOrLong || repeatedGroups) {
      return {
        risk: 'high',
        score: 90,
        reason: 'Phone number is invalid or malformed',
        spam: true,
        spamScore: 95,
        spamReason: 'Invalid or malformed phone number detected',
        matchedPattern: null
      };
    }

    return {
      risk: 'low',
      score: 20,
      reason: 'Parsed validation failed but heuristics indicate a low-risk number',
      spam: false,
      spamScore: 20,
      spamReason: 'Validation failed but no suspicious patterns detected',
      matchedPattern: { validationFailed: true }
    };
  }

  const normalizedType = (validation.type || '').toLowerCase();
  const suspiciousTypes = ['voip', 'premium_rate', 'pager', 'personal_number', 'uan', 'shared_cost', 'emergency', 'short_code'];

  if (repetitive) {
    return {
      risk: 'high',
      score: 85,
      reason: 'Phone number has repetitive digits and is likely spoofed',
      spam: true,
      spamScore: 90,
      spamReason: 'Repetitive digit patterns are common in spam and spoofed numbers',
      matchedPattern: { repetitive: true }
    };
  }

  if (shortOrLong) {
    return {
      risk: 'medium',
      score: 70,
      reason: `Phone number length is unusual (${digits.length} digits)`,
      spam: true,
      spamScore: 75,
      spamReason: 'Unusual number length often indicates a non-standard or suspicious phone number',
      matchedPattern: { length: digits.length }
    };
  }

  if (repeatedGroups) {
    return {
      risk: 'medium',
      score: 65,
      reason: 'Phone number has repeated digit groups',
      spam: true,
      spamScore: 70,
      spamReason: 'Repeated number groups are commonly used by spam and robocall numbers',
      matchedPattern: { repeatedGroups: true }
    };
  }

  // Check suspicious patterns based on starting codes and last-4 patterns
  // Determine which specific start code or last4 matched, if any
  let matchedStart = null;
  for (const p of suspiciousStartCodes) {
    if (String(nationalDigits).startsWith(String(p))) {
      matchedStart = String(p);
      break;
    }
  }
  const matchedLast4 = (digits.length >= 4 && suspiciousLast4.includes(digits.slice(-4))) ? digits.slice(-4) : null;

  if (matchedStart && matchedLast4) {
    return {
      risk: 'high',
      score: 88,
      reason: 'Phone number matches known suspicious start and last-4 pattern',
      spam: true,
      spamScore: 92,
      spamReason: 'Start code and trailing digits match known spam signatures',
      matchedPattern: { start: matchedStart, last4: matchedLast4 }
    };
  }

  if (matchedStart) {
    return {
      risk: 'medium',
      score: 60,
      reason: 'Phone number starts with a suspicious prefix',
      spam: true,
      spamScore: 70,
      spamReason: 'Starting code is in the suspicious prefix list',
      matchedPattern: { start: matchedStart }
    };
  }

  if (matchedLast4) {
    return {
      risk: 'medium',
      score: 62,
      reason: 'Phone number ends with a suspicious last-4 pattern',
      spam: true,
      spamScore: 72,
      spamReason: 'Trailing 4 digits match common spam/shortcode patterns',
      matchedPattern: { last4: matchedLast4 }
    };
  }

  // Sequential digit patterns are noted but not treated as a standalone spam signal
  const sequentialDetected = sequentialAsc || sequentialDesc;

  if (suspiciousTypes.some(type => normalizedType.includes(type))) {
    return {
      risk: 'medium',
      score: 55,
      reason: `Phone number type appears suspicious: ${validation.type || 'unknown'}`,
      spam: true,
      spamScore: 60,
      spamReason: `Suspicious phone number type detected: ${validation.type || 'unknown'}`
    };
  }
  // Note: earlier matchedStart already handles suspicious start codes; no separate fallback here.

  const country = validation.country || 'unknown';
  const lowRes = {
    risk: 'low',
    score: 20,
    reason: `Valid phone number from ${country}`,
    spam: false,
    spamScore: 20,
    spamReason: 'Phone number appears valid and low-risk'
  };
  if (sequentialDetected) {
    lowRes.matchedPattern = { sequential: true };
  }
  return lowRes;
}

module.exports = {
  validatePhoneNumber,
  extractPhoneNumbers,
  analyzePhoneRisk
};

// NLP enhancements for email analysis
// This module provides advanced text analysis beyond basic heuristics

function detectSpellingAnomalies(text = '') {
  if (!text) return { anomalies: [], score: 0 };

  // Common misspellings in phishing emails
  const commonMisspellings = [
    { pattern: /\bverify\b/gi, correct: 'verify', count: 0 },
    { pattern: /\bconfrim\b/gi, correct: 'confirm', count: 0 },
    { pattern: /\buccount\b/gi, correct: 'account', count: 0 },
    { pattern: /\bsecruity\b/gi, correct: 'security', count: 0 },
    { pattern: /\bclcik\b/gi, correct: 'click', count: 0 },
    { pattern: /\bpasswrd\b/gi, correct: 'password', count: 0 },
    { pattern: /\bupdat\b/gi, correct: 'update', count: 0 }
  ];

  const anomalies = [];
  commonMisspellings.forEach(item => {
    const matches = text.match(item.pattern);
    if (matches) {
      anomalies.push({
        misspelling: matches[0],
        correct: item.correct,
        count: matches.length
      });
    }
  });

  // Risk score: each anomaly adds 10 points
  const score = Math.min(anomalies.length * 10, 40);

  return { anomalies, score, detected: anomalies.length > 0 };
}

function detectRequestForAction(text = '') {
  if (!text) return { actions: [], score: 0 };

  const actionPhrases = [
    'click here',
    'click the link',
    'verify now',
    'confirm now',
    'update immediately',
    'act now',
    'take action',
    'reply immediately',
    'provide information',
    'submit your information',
    'download attachment',
    'open attachment',
    'enable macros'
  ];

  const detected = actionPhrases.filter(phrase => 
    text.toLowerCase().includes(phrase.toLowerCase())
  );

  return {
    actions: detected,
    score: Math.min(detected.length * 8, 30),
    detected: detected.length > 0
  };
}

function detectSuspiciousLinks(text = '') {
  if (!text) return { links: [], score: 0 };

  const urlRegex = /(https?:\/\/[^\s"'<>]+)/gi;
  const matches = text.match(urlRegex) || [];

  const suspiciousLinks = matches.filter(url => {
    // Short URLs (bit.ly, tinyurl, etc.) are often used in phishing
    if (/bit\.ly|tinyurl|short\.link|goo\.gl|ow\.ly/i.test(url)) {
      return true;
    }
    // URLs with many subdomains
    if ((url.match(/\./g) || []).length > 3) {
      return true;
    }
    // URLs with IP addresses
    if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
      return true;
    }
    return false;
  });

  return {
    links: suspiciousLinks,
    score: Math.min(suspiciousLinks.length * 15, 40),
    detected: suspiciousLinks.length > 0
  };
}

function detectEmotionalTriggers(text = '') {
  if (!text) return { triggers: [], score: 0 };

  const triggers = [
    { pattern: /\b(afraid|danger|threat|risk|urgent|critical|emergency)\b/gi, type: 'fear' },
    { pattern: /\b(congratulations|won|claim|reward|bonus|prize)\b/gi, type: 'greed' },
    { pattern: /\b(shame|embarrass|compromise|exposed|leak)\b/gi, type: 'shame' },
    { pattern: /\b(limited time|expires?|hurry|last chance)\b/gi, type: 'urgency' }
  ];

  const detected = [];
  triggers.forEach(trigger => {
    const matches = text.match(trigger.pattern);
    if (matches) {
      matches.forEach(match => {
        detected.push({ word: match, type: trigger.type });
      });
    }
  });

  return {
    triggers: detected,
    score: Math.min(detected.length * 5, 35),
    detected: detected.length > 0
  };
}

function analyzeEmailText(emailText = '') {
  const spelling = detectSpellingAnomalies(emailText);
  const actions = detectRequestForAction(emailText);
  const links = detectSuspiciousLinks(emailText);
  const emotions = detectEmotionalTriggers(emailText);

  const totalScore = spelling.score + actions.score + links.score + emotions.score;
  const nlpRiskScore = Math.min(totalScore, 100);

  return {
    spelling,
    actions,
    links,
    emotions,
    nlpRiskScore,
    riskLevel: nlpRiskScore >= 70 ? 'High' : nlpRiskScore >= 40 ? 'Medium' : 'Low'
  };
}

module.exports = {
  detectSpellingAnomalies,
  detectRequestForAction,
  detectSuspiciousLinks,
  detectEmotionalTriggers,
  analyzeEmailText
};

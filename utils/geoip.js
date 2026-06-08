const geoip = require('geoip-lite');

// Country code to name mapping (same as phone utils)
const countryNames = {
  'US': 'United States', 'GB': 'United Kingdom', 'CA': 'Canada', 'AU': 'Australia',
  'DE': 'Germany', 'FR': 'France', 'IT': 'Italy', 'ES': 'Spain', 'NL': 'Netherlands',
  'SE': 'Sweden', 'NO': 'Norway', 'DK': 'Denmark', 'FI': 'Finland', 'PL': 'Poland',
  'RU': 'Russia', 'CN': 'China', 'IN': 'India', 'JP': 'Japan', 'BR': 'Brazil',
  'MX': 'Mexico', 'ZA': 'South Africa', 'NZ': 'New Zealand', 'SG': 'Singapore',
  'HK': 'Hong Kong', 'KR': 'South Korea', 'TH': 'Thailand', 'VN': 'Vietnam'
};

const fetch = globalThis.fetch || (() => {
  try {
    const nodeFetch = require('node-fetch');
    return nodeFetch.default || nodeFetch;
  } catch (err) {
    return null;
  }
})();

function normalizeIp(ip) {
  if (!ip || typeof ip !== 'string') return '';
  let normalized = ip.trim();

  if (/^[a-zA-Z]+:\/\//.test(normalized)) {
    try {
      normalized = new URL(normalized).hostname;
    } catch (err) {
      normalized = normalized.replace(/^[a-zA-Z]+:\/\//, '');
    }
  }

  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(normalized)) {
    normalized = normalized.split(':')[0];
  }

  if (normalized.includes('%')) {
    normalized = normalized.split('%')[0];
  }

  return normalized;
}

function isValidIpv4(ip) {
  return /^((25[0-5]|2[0-4]\d|[01]?\d?\d)(\.|$)){4}$/.test(ip);
}

function isPrivateIp(ip) {
  return /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(ip);
}

function getPrivateIpDescription(ip) {
  if (/^10\./.test(ip)) {
    return { type: 'private', range: '10.0.0.0/8', description: 'RFC1918 private network (10/8)' };
  }
  if (/^192\.168\./.test(ip)) {
    return { type: 'private', range: '192.168.0.0/16', description: 'RFC1918 private network (192.168/16)' };
  }
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) {
    return { type: 'private', range: '172.16.0.0/12', description: 'RFC1918 private network (172.16/12)' };
  }
  if (/^127\./.test(ip)) {
    return { type: 'loopback', range: '127.0.0.0/8', description: 'Loopback address, local host only' };
  }
  if (/^169\.254\./.test(ip)) {
    return { type: 'link-local', range: '169.254.0.0/16', description: 'Link-local address automatically assigned when DHCP is unavailable' };
  }
  return { type: 'reserved', range: 'reserved', description: 'Reserved or non-routable address' };
}

async function fetchExternalGeo(ip) {
  if (!fetch) return null;
  try {
    const response = await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {
      headers: { 'Accept': 'application/json' }
    });
    if (!response.ok) return null;
    const data = await response.json();
    if (data.error) return null;

    return {
      ip,
      country: data.country_code || data.country || 'Unknown',
      countryName: data.country_name || null,
      region: data.region || null,
      city: data.city || null,
      timezone: data.timezone || null,
      ll: data.latitude != null && data.longitude != null ? [data.latitude, data.longitude] : null,
      org: data.org || null,
      postal: data.postal || null,
      fallback: true
    };
  } catch (err) {
    return null;
  }
}

async function getIpGeolocation(ip) {
  const normalizedIp = normalizeIp(ip);
  if (!normalizedIp || !isValidIpv4(normalizedIp)) {
    return { ip, error: 'Invalid IPv4 address' };
  }

  const geo = geoip.lookup(normalizedIp);
  if (geo) {
    const countryName = countryNames[geo.country] || geo.country || 'Unknown';
    const locationString = [geo.city, geo.region, countryName].filter(Boolean).join(', ');
    return {
      ip: normalizedIp,
      country: geo.country || 'Unknown',
      countryName: countryName,
      region: geo.region || 'Unknown',
      city: geo.city || 'Unknown',
      location: locationString,
      timezone: geo.timezone || 'Unknown',
      ll: geo.ll || null,
      metro: geo.metro || null,
      area: geo.area || null,
      source: 'local',
      type: 'public',
      org: null,
      isp: null
    };
  }

  if (isPrivateIp(normalizedIp)) {
    const privateInfo = getPrivateIpDescription(normalizedIp);
    return {
      ip: normalizedIp,
      source: 'private',
      type: privateInfo.type,
      range: privateInfo.range,
      description: privateInfo.description,
      location: `Private Network (${privateInfo.range})`,
      countryName: 'Local Network',
      org: null,
      isp: null
    };
  }

  const fallbackGeo = await fetchExternalGeo(normalizedIp);
  if (fallbackGeo) {
    fallbackGeo.source = 'external';
    fallbackGeo.type = 'public';
    const countryName = fallbackGeo.countryName || countryNames[fallbackGeo.country] || fallbackGeo.country || 'Unknown';
    fallbackGeo.countryName = countryName;
    fallbackGeo.location = [fallbackGeo.city, fallbackGeo.region, countryName].filter(Boolean).join(', ');
    return fallbackGeo;
  }

  return { ip: normalizedIp, error: 'IP location unavailable' };
}

function extractIpFromHeaders(headers = {}) {
  const headerNames = [
    'x-originating-ip',
    'x-forwarded-for',
    'x-real-ip',
    'cf-connecting-ip',
    'true-client-ip',
    'x-client-ip'
  ];

  for (const name of headerNames) {
    const value = headers[name] || headers[name.toLowerCase()] || '';
    if (value) {
      const match = String(value).match(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/);
      if (match) return match[0];
    }
  }

  return null;
}

function analyzeIpRisk(geo) {
  if (geo.error) {
    return { risk: 'unknown', score: 0, reason: geo.error };
  }

  if (geo.type === 'private' || geo.type === 'loopback' || geo.type === 'link-local' || geo.type === 'reserved') {
    return {
      risk: 'low',
      score: 5,
      reason: `${geo.description || 'Private or reserved IP address'} (range: ${geo.range || 'unknown'}, source: ${geo.source || 'unknown'})`
    };
  }

  const vpnRegions = ['CN', 'RU', 'KP'];
  if (geo.country && vpnRegions.includes(geo.country)) {
    return {
      risk: 'medium',
      score: 40,
      reason: `IP originates from high-risk region: ${geo.country} (source: ${geo.source || 'unknown'})`
    };
  }

  const city = geo.city || 'Unknown';
  const country = geo.country || 'Unknown';
  return {
    risk: 'low',
    score: 10,
    reason: `IP geolocation: ${city}, ${country} (source: ${geo.source || 'unknown'})`
  };
}

module.exports = {
  getIpGeolocation,
  extractIpFromHeaders,
  analyzeIpRisk
};

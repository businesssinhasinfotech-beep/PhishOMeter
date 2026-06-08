const assert = require('assert');
const { analyzePhoneRisk } = require('../utils/phonenumbers');

const cases = [
  { input: '+1 900 123 40000', expect: { spam: true, risk: 'high' } },
  { input: '9000000000', expect: { spam: true } },
  { input: '1111111111', expect: { spam: true, risk: 'high' } },
  { input: '+1 (555) 123-4567', expect: { spam: false } },
  { input: '155512341234', expect: { spam: true } },
  { input: '+44 800 123 0000', expect: { spam: true } },
  { input: '1234567890', expect: { spam: false } },
  { input: '+1-800-246-8246', expect: { spam: true } },
  { input: '8775554321', expect: { spam: true } }
];

let passed = 0;
const results = [];
for (const c of cases) {
  try {
    const r = analyzePhoneRisk(c.input);
    // basic assertions: spam flag and risk when specified
    if (c.expect.spam !== undefined) assert.strictEqual(Boolean(r.spam), Boolean(c.expect.spam), `spam mismatch for ${c.input}`);
    if (c.expect.risk) assert.strictEqual(r.risk, c.expect.risk, `risk level mismatch for ${c.input}`);
    results.push({ input: c.input, ok: true, out: r });
    passed++;
  } catch (err) {
    results.push({ input: c.input, ok: false, error: err.message });
  }
}

console.log(JSON.stringify({ timestamp: new Date().toISOString(), passed, total: cases.length, results }, null, 2));
if (passed !== cases.length) process.exitCode = 2;

const http = require('http');

const testNumbers = [
  { input: '+1 (555) 123-4567', expected: 'low' },
  { input: '8775554321', expected: 'high' }
];

async function testEndpoint(phone) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify({ phone });
    const options = {
      hostname: 'localhost',
      port: 4000,
      path: '/api/scan-phone-ip',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': data.length
      }
    };

    const req = http.request(options, (res) => {
      let body = '';
      res.on('data', chunk => body += chunk);
      res.on('end', () => {
        try {
          const parsed = JSON.parse(body);
          resolve(parsed);
        } catch (e) {
          reject(e);
        }
      });
    });

    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

async function run() {
  console.log('Testing /api/scan-phone-ip endpoint...\n');
  const results = [];
  for (const test of testNumbers) {
    try {
      const response = await testEndpoint(test.input);
      const riskLevel = response.result?.phone?.risk?.risk;
      const passed = riskLevel === test.expected;
      results.push({
        input: test.input,
        expected: test.expected,
        actual: riskLevel,
        passed,
        response
      });
      console.log(`✓ ${test.input} → ${riskLevel} (expected: ${test.expected})`);
    } catch (error) {
      results.push({
        input: test.input,
        passed: false,
        error: error.message
      });
      console.log(`✗ ${test.input} → ERROR: ${error.message}`);
    }
  }
  console.log('\n' + JSON.stringify({ passed: results.filter(r => r.passed).length, total: results.length, results }, null, 2));
}

run().catch(console.error);

const { analyzePhoneRisk } = require('../utils/phonenumbers');

const samples = [
  '+1 900 123 40000', // start+last4 match
  '9000000000',
  '1111111111', // repetitive
  '+1 (555) 123-4567', // normal US
  '155512341234', // trailing 1234
  '+44 800 123 0000', // UK-like
  '1234567890',
  '+1-800-246-8246', // trailing 2468
  '8775554321'
];

function run() {
  const results = samples.map(s => {
    const r = analyzePhoneRisk(s);
    return { input: s, result: r };
  });
  console.log(JSON.stringify({ timestamp: new Date().toISOString(), results }, null, 2));
}

run();

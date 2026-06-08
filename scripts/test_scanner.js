const { scanEmailPayload } = require('../scanner');

(async () => {
  const payload = {
    rawText: 'Dear user,\n\nWe detected unusual activity on your account. Please verify immediately: https://example.com/verify\n\nThank you.',
    headers: {
      from: 'Support <support@gmail.com>',
      'dkim-signature': 'v=1; a=rsa-sha256; s=202101; d=gmail.com; h=from:subject:date:message-id; bh=...; b=...'
    },
    attachments: []
  };

  try {
    const result = await scanEmailPayload(payload);
    console.log(JSON.stringify(result, null, 2));
  } catch (err) {
    console.error('Error running scanEmailPayload:', err);
    process.exitCode = 2;
  }
})();

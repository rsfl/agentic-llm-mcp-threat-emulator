const http = require('node:http');
const https = require('node:https');

const baseUrl = new URL(process.env.SPLUNK_REST_URL || 'https://localhost:8089');
const username = process.env.SPLUNK_USER || 'admin';
const password = process.env.SPLUNK_PASSWORD || 'Password1';

function request(method, route, fields) {
  return new Promise((resolve, reject) => {
    const url = new URL(route, baseUrl);
    const body = fields ? new URLSearchParams(fields).toString() : undefined;
    const transport = url.protocol === 'https:' ? https : http;
    const req = transport.request(url, {
      method,
      rejectUnauthorized: process.env.SPLUNK_VERIFY_TLS === 'true',
      headers: {
        Authorization: `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`,
        ...(body ? {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body),
        } : {}),
      },
      timeout: 30000,
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: response.statusCode, text, json: () => JSON.parse(text) });
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`Splunk request timed out: ${route}`)));
    if (body) req.write(body);
    req.end();
  });
}

async function requireOk(method, route, fields) {
  const response = await request(method, route, fields);
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Splunk ${method} ${route} returned ${response.status}: ${response.text.slice(0, 500)}`);
  }
  return response;
}

async function search(spl) {
  const response = await requireOk('POST', '/services/search/jobs/export', {
    search: `search ${spl}`,
    output_mode: 'json',
    earliest_time: '0',
    latest_time: 'now',
  });
  return response.text.trim().split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line))
    .filter(item => item.result).map(item => item.result);
}

module.exports = { request, requireOk, search };

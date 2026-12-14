// Constant arrival rate against Edge. Warm-up and measurement are one
// scenario, so the same VUs and connections carry both; each request is
// tagged with the phase it started in and only "measure" is reported.
//
//   k6 run -e TARGET=http://HOST:8080/hop -e RATE=3500 -e TOKEN=... load/chain.js

import http from 'k6/http';
import { check } from 'k6';
import exec from 'k6/execution';
import { buildSummary, TREND_STATS } from './summary.js';

function env(name, fallback) {
  const v = __ENV[name];
  if (v === undefined || v === '') {
    if (fallback === undefined) throw new Error(`${name} is required`);
    return fallback;
  }
  return v;
}

const TARGET = env('TARGET');
const RATE = Number(env('RATE'));
const WARMUP_S = Number(env('WARMUP_S', 30));
const DURATION_S = Number(env('DURATION_S', 60));
// All VUs are allocated up front: a VU created mid-run would open a
// connection inside the window.
const VUS = Number(env('VUS', Math.max(50, Math.ceil(RATE / 10))));
const TIMEOUT = env('TIMEOUT', '15s');
const EXPECT_BYTES = Number(env('EXPECT_BYTES', 256));
const SUMMARY = env('SUMMARY', 'summary.json');
const TOKEN = env('TOKEN').trim();

const WARMUP_MS = WARMUP_S * 1000;
const BODY = '{"payload":"0123456789abcdef"}';

export const options = {
  discardResponseBodies: true,
  summaryTrendStats: TREND_STATS,
  scenarios: {
    load: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: `${WARMUP_S + DURATION_S}s`,
      preAllocatedVUs: VUS,
      maxVUs: VUS,
      gracefulStop: '5s',
    },
  },
  // k6 only reports tagged sub-metrics that have a threshold.
  thresholds: {
    'http_req_duration{phase:warmup}': ['max>=0'],
    'http_req_duration{phase:measure}': ['max>=0'],
    'http_req_failed{phase:warmup}': ['rate>=0'],
    'http_req_failed{phase:measure}': ['rate>=0'],
    'checks{phase:warmup}': ['rate>=0'],
    'checks{phase:measure}': ['rate>=0'],
  },
};

const PARAMS = {};
for (const phase of ['warmup', 'measure']) {
  PARAMS[phase] = {
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TOKEN}` },
    timeout: TIMEOUT,
    tags: { phase },
  };
}
const EXPECT_LENGTH = String(EXPECT_BYTES);

export default function () {
  const phase = Date.now() - exec.scenario.startTime < WARMUP_MS ? 'warmup' : 'measure';
  const res = http.post(TARGET, BODY, PARAMS[phase]);
  check(
    res,
    {
      'status is 200': (r) => r.status === 200,
      'HTTP/1.1': (r) => r.proto === 'HTTP/1.1',
      'fixed size': (r) => r.headers['Content-Length'] === EXPECT_LENGTH,
    },
    { phase },
  );
}

export function handleSummary(data) {
  const summary = buildSummary(data, {
    target: TARGET,
    rate: RATE,
    warmup_s: WARMUP_S,
    duration_s: DURATION_S,
    vus: VUS,
    timeout: TIMEOUT,
    expect_bytes: EXPECT_BYTES,
    rate_tolerance: Number(env('RATE_TOLERANCE', 0.01)),
    dropped_tolerance: Number(env('DROPPED_TOLERANCE', 0.001)),
  });
  const verdict = summary.verdict.ok ? 'OK' : `INVALID: ${summary.verdict.problems.join('; ')}`;
  return {
    stdout: `${summary.measure.requests} requests in the window, verdict ${verdict}\n`,
    [SUMMARY]: JSON.stringify(summary, null, 2) + '\n',
  };
}

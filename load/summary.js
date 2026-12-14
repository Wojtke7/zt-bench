// The per-run result built from k6's end-of-test data.

export const TREND_STATS = ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'p(99.9)', 'max', 'count'];

function values(data, name) {
  const m = data.metrics[name];
  return m ? m.values : null;
}

function latency(data, phase) {
  const v = values(data, `http_req_duration{phase:${phase}}`);
  if (!v || !v.count) return null;
  return {
    avg: v.avg,
    min: v.min,
    med: v.med,
    p90: v['p(90)'],
    p95: v['p(95)'],
    p99: v['p(99)'],
    p999: v['p(99.9)'],
    max: v.max,
  };
}

function phaseResult(data, phase, seconds, rate) {
  const duration = values(data, `http_req_duration{phase:${phase}}`);
  const failed = values(data, `http_req_failed{phase:${phase}}`);
  const checks = values(data, `checks{phase:${phase}}`);
  const requests = duration && duration.count ? duration.count : 0;
  return {
    seconds,
    requests,
    expected_requests: rate * seconds,
    // k6's own rate of a tagged sub-metric is divided by the whole test length.
    achieved_rps: seconds > 0 ? requests / seconds : 0,
    failed_requests: failed ? failed.passes : 0, // passes of http_req_failed = failures
    failed_checks: checks ? checks.fails : 0,
    // k6 does not tag dropped iterations with a phase; with constant-arrival-rate
    // every missing request in the phase is a dropped iteration.
    dropped_estimate: Math.max(0, rate * seconds - requests),
    latency_ms: latency(data, phase),
  };
}

export function buildSummary(data, params) {
  const measure = phaseResult(data, 'measure', params.duration_s, params.rate);
  const warmup = phaseResult(data, 'warmup', params.warmup_s, params.rate);

  const dropped = values(data, 'dropped_iterations');
  const reqs = values(data, 'http_reqs');
  const vusMax = values(data, 'vus_max');
  const sent = values(data, 'data_sent');
  const received = values(data, 'data_received');
  const total = {
    requests: reqs ? reqs.count : 0,
    dropped_iterations: dropped ? dropped.count : 0,
    vus_max: vusMax ? vusMax.max : null,
    data_sent_bytes: sent ? sent.count : null,
    data_received_bytes: received ? received.count : null,
    test_run_ms: data.state ? data.state.testRunDurationMs : null,
  };

  const problems = [];
  if (measure.requests === 0) problems.push('no requests in the window');
  if (measure.failed_requests > 0) problems.push(`${measure.failed_requests} failed requests`);
  if (measure.failed_checks > 0) problems.push(`${measure.failed_checks} failed checks`);
  // Drops in the warm-up do not count: it starts cold, with every VU opening
  // its connections at once.
  if (measure.dropped_estimate > params.dropped_tolerance * measure.expected_requests) {
    problems.push(`${measure.dropped_estimate} dropped iterations in the window`);
  }
  const deviation = Math.abs(measure.requests - measure.expected_requests) / measure.expected_requests;
  if (measure.requests > 0 && deviation > params.rate_tolerance) {
    problems.push(`achieved ${measure.achieved_rps.toFixed(1)} rps, target ${params.rate}`);
  }

  return {
    schema: 1,
    params,
    measure,
    warmup,
    total,
    verdict: { ok: problems.length === 0, problems },
  };
}

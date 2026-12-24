import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';

const BASE_URL = (__ENV.CHECKOUT_BASE_URL || 'https://sentinelops-checkout.flyasp.net').replace(/\/+$/, '');
const OPS_KEY = __ENV.CHECKOUT_OPS_KEY || '';
const SCENARIO = (__ENV.SCENARIO || 'steady').toLowerCase();
const VUS = Math.max(1, parseInt(__ENV.VUS || '2', 10) || 2);
const DURATION = __ENV.DURATION || '60s';
const INJECT_FAULT = (__ENV.INJECT_FAULT || 'false').toLowerCase() === 'true';
const CLEAR_ON_TEARDOWN = (__ENV.CLEAR_ON_TEARDOWN || 'false').toLowerCase() === 'true';

const VALID_SCENARIOS = ['steady', 'bad-deploy', 'code-bug', 'pool-exhaustion'];
if (VALID_SCENARIOS.indexOf(SCENARIO) === -1) {
  throw new Error(`Invalid SCENARIO="${SCENARIO}". Expected one of: ${VALID_SCENARIOS.join(', ')}`);
}

const submitDurationMs = new Trend('checkout_submit_duration_ms', true);
const submit5xxRate = new Rate('checkout_submit_5xx_rate');
const submitOkRate = new Rate('checkout_submit_ok_rate');
const submitRequests = new Counter('checkout_submit_requests');
const submitErrors = new Counter('checkout_submit_errors');

const healthOkRate = new Rate('checkout_health_ok_rate');
const healthDurationMs = new Trend('checkout_health_duration_ms', true);

export const options = {
  scenarios: {
    checkout_traffic: {
      executor: 'constant-vus',
      vus: VUS,
      duration: DURATION,
    },
  },
  thresholds: {
    // Informative, non-aborting thresholds so fault demos never falsely hang.
    checkout_health_ok_rate: [{ threshold: 'rate>0.95', abortOnFail: false }],
    checkout_submit_duration_ms: [{ threshold: 'p(95)<5000', abortOnFail: false }],
    checkout_submit_5xx_rate: [
      {
        threshold: SCENARIO === 'steady' ? 'rate<0.05' : 'rate<1.0',
        abortOnFail: false,
      },
    ],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
};

function callFaultToggle(mode) {
  if (!OPS_KEY) {
    console.warn(`CHECKOUT_OPS_KEY not set; skipping /ops/faults/inject for mode="${mode}".`);
    return;
  }

  const body = mode === 'clear' || mode === 'none'
    ? { faultMode: 'none', enabled: false }
    : { faultMode: mode, enabled: true };

  const res = http.post(
    `${BASE_URL}/ops/faults/inject`,
    JSON.stringify(body),
    {
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${OPS_KEY}`,
      },
      tags: { endpoint: 'ops_faults_inject', scenario: mode },
      timeout: '10s',
    }
  );

  check(res, {
    'fault toggle returned 2xx': (r) => r.status >= 200 && r.status < 300,
  });
}

export function setup() {
  console.log(`Target: ${BASE_URL} | SCENARIO=${SCENARIO} | VUS=${VUS} | DURATION=${DURATION}`);

  if (INJECT_FAULT && SCENARIO !== 'steady') {
    callFaultToggle(SCENARIO);
  }

  return { scenario: SCENARIO };
}

function buildPayload(scenario) {
  const uniqueId = `${__VU}-${__ITER}-${Date.now()}`;
  const base = {
    customerEmail: `loadtest-${uniqueId}@sentinelops.example`,
    amountCents: 2500 + ((__ITER * 150) % 15000),
    currency: 'EUR',
    taxExempt: false,
    promoCode: 'SAVE10',
  };

  if (scenario === 'bad-deploy') {
    // Mix taxExempt=true to trigger DivideByZeroException 500s on bad-deploy / v2.3.8.
    base.taxExempt = __ITER % 2 === 0;
  } else if (scenario === 'code-bug') {
    // Mix LEGACY_NULL_META to trigger NullReferenceException 500s when enable_promo_v2 is active.
    base.promoCode = __ITER % 2 === 0 ? 'LEGACY_NULL_META' : 'SAVE10';
  }

  return base;
}

function checkHealth() {
  const res = http.get(`${BASE_URL}/health`, {
    tags: { endpoint: 'health', scenario: SCENARIO },
    timeout: '5s',
  });

  healthDurationMs.add(res.timings.duration, { scenario: SCENARIO });
  const ok = check(res, {
    '/health status is 200': (r) => r.status === 200,
  });
  healthOkRate.add(ok, { scenario: SCENARIO });
}

export default function () {
  // Periodically confirm /health stays 200 even during injected faults.
  if (__ITER % 5 === 0) {
    checkHealth();
  }

  const payload = buildPayload(SCENARIO);
  const res = http.post(`${BASE_URL}/api/checkout/submit`, JSON.stringify(payload), {
    headers: { 'Content-Type': 'application/json' },
    tags: {
      endpoint: 'checkout_submit',
      scenario: SCENARIO,
      tax_exempt: String(payload.taxExempt),
      promo_code: payload.promoCode,
    },
    timeout: SCENARIO === 'pool-exhaustion' ? '20s' : '10s',
  });

  const status = res.status;
  const is5xx = status >= 500;
  const isOk = status >= 200 && status < 300;

  submitRequests.add(1, { scenario: SCENARIO, status_code: String(status) });
  submitDurationMs.add(res.timings.duration, { scenario: SCENARIO, status_code: String(status) });
  submit5xxRate.add(is5xx, { scenario: SCENARIO });
  submitOkRate.add(isOk, { scenario: SCENARIO });

  if (is5xx) {
    submitErrors.add(1, { scenario: SCENARIO, status_code: String(status) });
  }

  if (SCENARIO === 'steady') {
    check(res, {
      'steady submit returned 2xx': (r) => r.status >= 200 && r.status < 300,
    });
  } else {
    check(res, {
      'checkout responded (not network timeout)': (r) => r.status > 0,
    });
  }

  // Keep concurrency high for pool-exhaustion; gentler pace for other scenarios.
  if (SCENARIO === 'pool-exhaustion') {
    sleep(0.1);
  } else {
    sleep(0.5);
  }
}

export function teardown() {
  if (CLEAR_ON_TEARDOWN && SCENARIO !== 'steady') {
    callFaultToggle('clear');
  }
}

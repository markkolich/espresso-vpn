// A small client for Espresso's JSON API under /api/v1. Each status page has a route there that
// serves exactly the record the page draws (espresso.components.views.View), already formatted.

let contextPath = '';
let base = '/api/v1';

export function configure(path) {
  contextPath = path;
  base = `${path}/api/v1`;
}

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function request(method, path) {
  const response = await fetch(base + path, { method, cache: 'no-store' });
  const text = await response.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch (e) {
    // Not JSON: a proxy's error page, say. The status below says what went wrong.
  }
  if (!response.ok) {
    throw new ApiError(response.status, (json && (json.error || json.message)) || `Request failed (HTTP ${response.status}).`);
  }
  return json;
}

const get = (path) => request('GET', path);

const id = (deviceId) => encodeURIComponent(deviceId);

export const api = {
  overview: () => get('/overview'),
  throughput: () => get('/throughput'),
  devices: () => get('/devices'),
  device: (deviceId) => get(`/devices/${id(deviceId)}`),
  connections: (deviceId) => get(`/devices/${id(deviceId)}/connections`),
  activity: () => get('/activity'),
  forwarding: () => get('/forwarding'),
  config: () => get('/config'),
  diagnostics: () => get('/diagnostics'),
  // Disabled, a device is disconnected and refused until it's enabled again or Espresso restarts.
  setEnabled: (deviceId, enabled) => request(enabled ? 'DELETE' : 'PUT', `/clients/${id(deviceId)}/disabled`),
};

// Links that leave the app: the JSON itself, profiles to download, and the Prometheus metrics.
export const links = {
  api: (path) => `${base}${path}`,
  mobileconfig: (deviceId) => `${base}/clients/${id(deviceId)}/mobileconfig`,
  metrics: () => `${contextPath}/metrics`,
};

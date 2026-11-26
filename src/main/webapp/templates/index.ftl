<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="10">
  <title>Espresso VPN</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22%3E%3Ctext y=%22.9em%22 font-size=%2290%22%3E☕️%3C/text%3E%3C/svg%3E">
  <style type="text/css">
    :root { --fg: #1d1d1f; --muted: #6e6e73; --bg: #fff; --panel: #f5f5f7; --line: #d2d2d7; --ok: #1a7f37; --warn: #9a6700; }
    @media (prefers-color-scheme: dark) { :root { --fg: #f5f5f7; --muted: #a1a1a6; --bg: #1c1c1e; --panel: #2c2c2e; --line: #3a3a3c; --ok: #3fb950; --warn: #d29922; } }
    body { margin: 0; padding: 24px; background: var(--bg); color: var(--fg); font: 14px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
    h1 { margin: 0 0 4px; font-size: 24px; }
    h2 { margin: 28px 0 8px; font-size: 16px; }
    .sub { color: var(--muted); margin: 0 0 16px; }
    .pill { display: inline-block; padding: 1px 8px; border-radius: 10px; background: var(--panel); border: 1px solid var(--line); font-size: 12px; }
    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .muted { color: var(--muted); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 24px; }
    table { border-collapse: collapse; width: 100%; }
    th, td { text-align: left; vertical-align: top; padding: 6px 10px; border-bottom: 1px solid var(--line); }
    th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
    td.label { color: var(--muted); white-space: nowrap; width: 1%; }
    code { font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
    .tunnels td { border: 0; padding: 2px 0; }
    a { color: inherit; }
    footer { margin-top: 32px; color: var(--muted); font-size: 12px; }
  </style>
</head>
<body>

  <h1>☕️ Espresso VPN</h1>
  <p class="sub"><span class="pill <#if connected gt 0>ok</#if>">${connected} connected</span> <span class="pill <#if halfOpen gt 0>warn</#if>">${halfOpen} half-open</span> <span class="muted">${now}, refreshes every 10s</span></p>

  <h2>Connected clients</h2>
  <#if sas?has_content>
  <table>
    <thead>
      <tr>
        <th>Client</th>
        <th>Virtual IP</th>
        <th>From</th>
        <th>State</th>
        <th>IKE</th>
        <th>MOBIKE</th>
        <th>Up</th>
        <th>Idle</th>
        <th>Tunnels: SPIs (ours / theirs), ESP, in, out</th>
      </tr>
    </thead>
    <tbody>
      <#list sas as sa>
      <tr>
        <td><strong>${sa.identity}</strong></td>
        <td><code>${sa.virtualIp}</code></td>
        <td><code>${sa.peer}</code></td>
        <td class="<#if sa.state == "ESTABLISHED">ok<#elseif sa.state == "INIT_DONE">warn<#else>muted</#if>">${sa.state}</td>
        <td><code>${sa.suite}</code></td>
        <td>${sa.mobike}</td>
        <td>${sa.age}</td>
        <td>${sa.idle}</td>
        <td>
          <table class="tunnels">
            <#list sa.tunnels as t>
            <tr<#if t.retired> class="muted"</#if>><td><code>${t.spis}</code> <code>${t.suite}</code><#if t.retired> (retired)</#if></td></tr>
            <tr<#if t.retired> class="muted"</#if>><td>in ${t.in}, out ${t.out}</td></tr>
            <#else>
            <tr><td class="muted">none</td></tr>
            </#list>
          </table>
        </td>
      </tr>
      </#list>
    </tbody>
  </table>
  <#else>
  <p class="muted">Nobody is connected.</p>
  </#if>

  <div class="grid">
    <div>
      <h2>Server</h2>
      <table>
        <#list server as row>
        <tr><td class="label">${row.label}</td><td><code>${row.value}</code></td></tr>
        </#list>
      </table>
    </div>
    <div>
      <h2>Counters since startup</h2>
      <table>
        <#list counters as row>
        <tr><td class="label">${row.label}</td><td><code>${row.value}</code></td></tr>
        </#list>
      </table>
    </div>
  </div>

  <h2>Configured clients</h2>
  <#if clients?has_content>
  <table>
    <thead>
      <tr>
        <th>Client</th>
        <th>Status</th>
        <th>Profile</th>
      </tr>
    </thead>
    <tbody>
      <#list clients as c>
      <tr>
        <td><strong>${c.id}</strong></td>
        <td><#if c.connected><span class="ok">connected</span><#else><span class="muted">not connected</span></#if></td>
        <td><a href="api/v1/clients/${c.id?url}/mobileconfig">${c.id}.mobileconfig</a></td>
      </tr>
      </#list>
    </tbody>
  </table>
  <#else>
  <p class="muted">No clients are configured in <code>espresso.clients</code>.</p>
  </#if>

  <footer>JSON: <a href="api/v1/status">api/v1/status</a> &middot; <a href="api/v1/sas">api/v1/sas</a> &middot; <a href="api/v1/clients">api/v1/clients</a> &middot; Espresso ${buildVersion.getVersion()} (${buildVersion.getBuildNumber()})</footer>

</body>
</html>

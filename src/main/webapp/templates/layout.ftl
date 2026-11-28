<#--
  The layout every status page shares: head, styles, navigation and footer.
  Each sentence stays on one line: the minifier strips line breaks.
-->
<#macro page refresh=false>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <#if refresh><noscript><meta http-equiv="refresh" content="10"></noscript></#if>
  <script src="${base}static/espresso.js?v=${buildVersion.getBuildNumber()?url}" defer></script>
  <title>${title}</title>
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22%3E%3Ctext y=%22.9em%22 font-size=%2290%22%3E☕️%3C/text%3E%3C/svg%3E">
  <style type="text/css">
    :root { --fg: #1d1d1f; --muted: #6e6e73; --bg: #fff; --panel: #f5f5f7; --line: #d2d2d7; --ok: #1a7f37; --warn: #9a6700; --down: #0a66d8; --up: #c2410c; --rtt: #8250df; --net: #0e7c86; --loss: #cf222e; --conn: #4d7c0f; --tcp: #4f46e5; --quic: #bf3989; --udp: #1a7f37; --accent: #0a66d8; }
    @media (prefers-color-scheme: dark) { :root { --fg: #f5f5f7; --muted: #a1a1a6; --bg: #1c1c1e; --panel: #2c2c2e; --line: #3a3a3c; --ok: #3fb950; --warn: #d29922; --down: #58a6ff; --up: #f0883e; --rtt: #bc8cff; --net: #39c5cf; --loss: #ff7b72; --conn: #a3e635; --tcp: #a5b4fc; --quic: #f778ba; --udp: #3fb950; --accent: #58a6ff; } }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--fg); font: 14px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
    header { position: sticky; top: 0; z-index: 1; background: var(--bg); border-bottom: 1px solid var(--line); }
    .bar { max-width: 1100px; margin: 0 auto; padding: 12px 24px 0; }
    .brand { font-weight: 700; font-size: 28px; text-decoration: none; }
    nav { display: flex; gap: 4px; overflow-x: auto; white-space: nowrap; margin-top: 8px; scrollbar-width: none; }
    nav a { padding: 8px 10px; text-decoration: none; color: var(--muted); border-bottom: 2px solid transparent; }
    nav a.active { color: var(--fg); border-bottom-color: var(--accent); font-weight: 600; }
    main { max-width: 1100px; margin: 0 auto; padding: 8px 24px 24px; }
    h1 { margin: 16px 0 4px; font-size: 22px; }
    h2 { margin: 28px 0 8px; font-size: 16px; }
    h3 { margin: 16px 0 4px; font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .03em; }
    .sub { color: var(--muted); margin: 0 0 16px; }
    .pill { display: inline-block; padding: 1px 8px; border-radius: 10px; background: var(--panel); border: 1px solid var(--line); font-size: 12px; font-weight: 400; }
    .pq { border-color: var(--ok); color: var(--ok); }
    .src { border-color: var(--accent); color: var(--accent); }
    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .muted { color: var(--muted); }
    .warnings { margin: 16px 0; padding: 10px 14px; border: 1px solid var(--warn); border-radius: 8px; color: var(--warn); }
    .warnings p { margin: 2px 0; }
    .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; background: var(--line); margin-right: 8px; vertical-align: middle; }
    .dot.on { background: var(--ok); }
    .devices { margin-top: 8px; }
    .device { padding: 12px 0; border-bottom: 1px solid var(--line); }
    .device-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; margin-bottom: 6px; }
    .device-head .totals { margin-left: auto; color: var(--muted); font-size: 12px; }
    .details { display: flex; flex-wrap: wrap; gap: 2px 14px; color: var(--muted); font-size: 13px; }
    .chart { display: block; width: 100%; height: 36px; overflow: visible; }
    .chart.big { height: 160px; }
    .chart.total { height: 72px; }
    .chart.strip { height: 48px; }
    .tiles { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin: 16px 0 4px; }
    .tile { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; min-width: 0; }
    .tile-label { color: var(--muted); font-size: 12px; }
    .tile-value { font-size: 24px; font-weight: 700; margin-top: 2px; white-space: nowrap; }
    .tile-unit { font-size: 13px; font-weight: 400; color: var(--muted); }
    .tile-detail { color: var(--muted); font-size: 11px; margin-top: 2px; }
    @media (max-width: 420px) { .tile { padding: 8px; } .tile-value { font-size: 19px; } .tile-unit { display: block; font-size: 11px; } }
    .total-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 8px; margin: 12px 0 6px; }
    .total-head .totals { margin-left: auto; color: var(--muted); font-size: 12px; }
    .chart polyline { fill: none; stroke-width: 1.5; stroke-linejoin: round; vector-effect: non-scaling-stroke; }
    .chart .down { stroke: var(--down); }
    .chart .up { stroke: var(--up); }
    .chart path.rtt { fill: none; stroke: var(--rtt); stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; stroke-dasharray: 4 3; vector-effect: non-scaling-stroke; }
    .chart path.net { fill: none; stroke: var(--net); stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; stroke-dasharray: 1 3; vector-effect: non-scaling-stroke; }
    .chart path.base { fill: none; stroke: var(--line); stroke-width: 1; vector-effect: non-scaling-stroke; }
    .chart path.loss { fill: none; stroke: var(--loss); stroke-width: 2; vector-effect: non-scaling-stroke; }
    .chart path.opened { fill: none; stroke: var(--conn); stroke-width: 2; opacity: .45; vector-effect: non-scaling-stroke; }
    .chart .conn { stroke: var(--conn); }
    .mix { display: flex; height: 14px; margin: 4px 0 8px; border-radius: 7px; overflow: hidden; background: var(--panel); }
    .mix span { display: block; height: 100%; }
    .mix-legend { display: flex; flex-wrap: wrap; gap: 4px 16px; font-size: 13px; }
    .swatch { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px; vertical-align: -1px; }
    .tcp { background: var(--tcp); }
    .quic { background: var(--quic); }
    .udp { background: var(--udp); }
    .other { background: var(--muted); }
    .note { color: var(--muted); font-size: 12px; margin: 4px 0 0; }
    .conns { font-size: 13px; }
    .conns th[data-sort] { cursor: pointer; user-select: none; }
    .conns th.sorted { color: var(--fg); }
    .conns th.sorted::after { content: " \2195"; }
    .conns .num { text-align: right; white-space: nowrap; }
    .conns td { line-height: 1.35; }
    .conns strong { word-break: break-all; }
    .tcp-pill { border-color: var(--tcp); color: var(--tcp); }
    .udp-pill { border-color: var(--udp); color: var(--udp); }
    .quic-pill { border-color: var(--quic); color: var(--quic); }
    .live-dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--ok); margin-right: 6px; animation: pulse 2s ease-in-out infinite; }
    @keyframes pulse { 50% { opacity: .3; } }
    @media (prefers-reduced-motion: reduce) { .live-dot { animation: none; } }
    .axis { display: flex; justify-content: space-between; color: var(--muted); font-size: 11px; margin-top: 4px; }
    .down-key { color: var(--down); }
    .up-key { color: var(--up); }
    .rtt-key { color: var(--rtt); }
    .net-key { color: var(--net); }
    .loss-key { color: var(--loss); }
    .conn-key { color: var(--conn); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(360px, 100%), 1fr)); gap: 0 24px; }
    .scroll { overflow-x: auto; }
    table { border-collapse: collapse; width: 100%; }
    th, td { text-align: left; vertical-align: top; padding: 6px 10px; border-bottom: 1px solid var(--line); }
    th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
    td.label { color: var(--muted); white-space: nowrap; width: 1%; }
    td.name { color: var(--muted); width: 45%; }
    tr.set td code { font-weight: 600; }
    .key { color: var(--muted); font-size: 11px; word-break: break-all; }
    .tunnels td { border: 0; padding: 2px 0; }
    code { font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, monospace; }
    a { color: inherit; }
    footer { max-width: 1100px; margin: 0 auto; padding: 0 24px 24px; color: var(--muted); font-size: 12px; }
    footer p { margin: 0 0 4px; }
    @media (max-width: 600px) { .bar, main, footer { padding-left: 16px; padding-right: 16px; } th, td { padding: 6px; } }
  </style>
</head>
<body<#if refresh> data-refresh="10000"</#if>>
  <header>
    <div class="bar">
      <a class="brand" href="${base}">☕️ Espresso VPN</a>
      <nav>
        <a href="${base}"<#if active == "overview"> class="active"</#if>>Overview</a>
        <a href="${base}devices"<#if active == "devices"> class="active"</#if>>Devices</a>
        <a href="${base}activity"<#if active == "activity"> class="active"</#if>>Activity</a>
        <a href="${base}config"<#if active == "config"> class="active"</#if>>Configuration</a>
        <a href="${base}diagnostics"<#if active == "diagnostics"> class="active"</#if>>Diagnostics</a>
      </nav>
    </div>
  </header>
  <main>
    <#nested>
  </main>
  <footer>
    <p>Espresso ${buildVersion.getVersion()} (${buildVersion.getBuildNumber()}) &middot; ${now}<#if refresh>, refreshes every 10s</#if></p>
    <p>Crafted with ❤️ by <a href="https://mark.koli.ch/">Mark S. Kolich</a>.</p>
    <p>Espresso is free &amp; open-source on <a href="https://github.com/markkolich/espresso-vpn">GitHub</a>.</p>
  </footer>
</body>
</html>
</#macro>

<#macro chart line chart big=false size="">
<svg class="chart<#if big> big</#if><#if size?has_content> ${size}</#if>" viewBox="0 0 ${chart.width?c} ${chart.height?c}" preserveAspectRatio="none" role="img" aria-label="${line.summary}"><title>${line.summary}</title><polyline class="up" points="${line.up}"/><polyline class="down" points="${line.down}"/><#if line.internet?has_content><path class="net" d="${line.internet}"/></#if><#if line.latency?has_content><path class="rtt" d="${line.latency}"/></#if></svg>
</#macro>

<#macro events list showClient=true>
<div class="scroll">
<table>
  <thead>
    <tr>
      <th>When</th>
      <#if showClient><th>Device</th></#if>
      <th>What</th>
      <th>From</th>
      <th>Detail</th>
    </tr>
  </thead>
  <tbody>
    <#list list as e>
    <tr>
      <td class="label">${e.time}</td>
      <#if showClient><td><strong>${e.client}</strong></td></#if>
      <td class="${e.style}">${e.what}</td>
      <td><code>${e.peer}</code></td>
      <td class="muted">${e.detail}</td>
    </tr>
    </#list>
  </tbody>
</table>
</div>
</#macro>

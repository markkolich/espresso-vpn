<#import "/templates/layout.ftl" as l>
<#import "/templates/connections.ftl" as c>
<#if missing??>
<@l.page>
  <h1>Not found</h1>
  <p class="sub">No device <code>${missing}</code> in <code>espresso.clients</code>. <a href="${base}devices">All devices</a></p>
</@l.page>
<#else>
<#assign device = view.device sas = view.sas packets = view.packets loss = view.loss connections = view.connections events = view.events chart = view.chart strip = view.strip>
<@l.page refresh=true>
  <h1><span class="dot<#if device.connected> on</#if>"></span>${device.id} <#if device.postQuantum><span class="pill pq">post-quantum</span></#if></h1>
  <p class="sub"><#if device.connected>Connected for ${device.connectedFor} from <code>${device.peer}</code> as <code>${device.virtualIp}</code><#else>Not connected</#if> &middot; <a href="${base}api/v1/clients/${device.id?url}/mobileconfig">${device.id}.mobileconfig</a></p>

  <h2>Last 24 hours <span class="muted">&middot; <span class="down-key">${device.downDay} down</span>, <span class="up-key">${device.upDay} up</span><#if device.latencyTypical?has_content>, latency <span class="rtt-key">to the device</span></#if><#if device.internetTypical?has_content><#if device.latencyTypical?has_content> and<#else>, latency</#if> <span class="net-key">to the internet</span></#if></span></h2>
  <@l.chart line=device.traffic chart=chart big=true/>
  <div class="axis"><span>24 hours ago</span><span>18h</span><span>12h</span><span>6h</span><span>now</span></div>

  <h2>Connections <span class="muted">&middot; open right now, updated live</span></h2>
  <div id="live" data-src="${base}devices/${device.id?url}/connections"><@c.table open=view.openConnections/></div>
  <p class="note">Names come from each connection's TLS server name, else from what the device looked up in DNS. Latency is the lowest round trip <span class="rtt-key">to the device</span>, and how long connecting <span class="net-key">to the server</span> took. Tap a heading to sort.</p>

  <h2>Retransmissions <span class="muted">&middot; <span class="loss-key">share of TCP data resent to the device</span></span></h2>
  <svg class="chart strip" viewBox="0 0 ${strip.width?c} ${strip.height?c}" preserveAspectRatio="none" role="img" aria-label="${loss.summary}"><title>${loss.summary}</title><path class="base" d="M0,${(strip.height - 1)?c} H${strip.width?c}"/><#if loss.bars?has_content><path class="loss" d="${loss.bars}"/></#if></svg>
  <p class="note">${loss.summary}. Data the device didn't acknowledge in time, so Espresso sent it again: loss on the device's link, usually cellular or weak Wi-Fi.</p>

  <h2>TCP connections <span class="muted">&middot; <span class="conn-key">open</span>, and bars of opened per minute</span></h2>
  <svg class="chart strip" viewBox="0 0 ${strip.width?c} ${strip.height?c}" preserveAspectRatio="none" role="img" aria-label="${connections.summary}"><title>${connections.summary}</title><path class="base" d="M0,${(strip.height - 1)?c} H${strip.width?c}"/><#if connections.opened?has_content><path class="opened" d="${connections.opened}"/></#if><polyline class="conn" points="${connections.open}"/></svg>
  <p class="note">${connections.summary}.</p>

  <h2>Traffic mix <span class="muted">&middot; last 24 hours, both ways</span></h2>
  <#if device.mix?has_content>
  <div class="mix"><#list device.mix as m><span class="${m.style}" style="width: ${m.width}" title="${m.name}: ${m.percent}, ${m.bytes}"></span></#list></div>
  <div class="mix-legend"><#list device.mix as m><span><span class="swatch ${m.style}"></span>${m.name} ${m.percent} <span class="muted">${m.bytes}</span></span></#list></div>
  <p class="note">QUIC is UDP to port 443: HTTP/3, which much of an iPhone's traffic uses.</p>
  <#else>
  <p class="muted">No traffic in the last 24 hours.</p>
  </#if>

  <div class="grid">
    <div>
      <h2>Since startup</h2>
      <table>
        <tr><td class="label">Down / up</td><td>${device.downTotal} / ${device.upTotal}</td></tr>
        <tr><td class="label">Packets down / up</td><td>${packets}</td></tr>
        <tr><td class="label">Latency</td><td><#if device.latency?has_content><span class="rtt-key">${device.latency}</span> now<#else><span class="muted">no recent TCP traffic</span></#if><#if device.latencyTypical?has_content>, typically ${device.latencyTypical}</#if><br><span class="muted">lowest TCP round trip to the device each minute</span></td></tr>
        <tr><td class="label">Internet latency</td><td><#if device.internetLatency?has_content><span class="net-key">${device.internetLatency}</span> now<#else><span class="muted">no recent connections</span></#if><#if device.internetTypical?has_content>, typically ${device.internetTypical}</#if><br><span class="muted">quickest TCP connect from Espresso to a server each minute</span></td></tr>
        <tr><td class="label">Retransmitted</td><td><#if device.retransmitted?has_content><span class="loss-key">${device.retransmitted}</span> of TCP data, last 24 hours<#else><span class="muted">too little TCP data to tell</span></#if></td></tr>
        <tr><td class="label">TCP connections</td><td>${device.connectionsOpen?c} open, ${device.connectionsOpened?c} opened in 24 hours</td></tr>
        <tr><td class="label">Connections</td><td>${device.connections?c}</td></tr>
        <tr><td class="label">Auth failures</td><td><#if device.authFailures gt 0><span class="warn">${device.authFailures?c}</span><#else>0</#if></td></tr>
      </table>
    </div>
    <#list sas as sa>
    <div>
      <h2>IKE SA <span class="muted">&middot; ${sa.state}</span></h2>
      <table>
        <tr><td class="label">Virtual IP</td><td><code>${sa.virtualIp}</code></td></tr>
        <tr><td class="label">From</td><td><code>${sa.peer}</code></td></tr>
        <tr><td class="label">IKE</td><td><code>${sa.suite}</code></td></tr>
        <tr><td class="label">MOBIKE</td><td>${sa.mobike}</td></tr>
        <tr><td class="label">Post-quantum</td><td<#if sa.postQuantum == "yes"> class="ok"</#if>>${sa.postQuantum}</td></tr>
        <tr><td class="label">Up / idle</td><td>${sa.age} / ${sa.idle}</td></tr>
        <#list sa.tunnels as t>
        <tr<#if t.retired> class="muted"</#if>><td class="label">Tunnel<#if t.retired> (retired)</#if></td><td><code>${t.spis}</code> <code>${t.suite}</code><br>in ${t.in}, out ${t.out}</td></tr>
        </#list>
      </table>
    </div>
    </#list>
  </div>

  <h2>Activity</h2>
  <#if events?has_content>
  <@l.events list=events showClient=false/>
  <#else>
  <p class="muted">Nothing since the server started.</p>
  </#if>
</@l.page>
</#if>

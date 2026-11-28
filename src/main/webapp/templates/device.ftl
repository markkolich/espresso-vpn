<#import "/templates/layout.ftl" as l>
<#if missing??>
<@l.page>
  <h1>Not found</h1>
  <p class="sub">No device <code>${missing}</code> in <code>espresso.clients</code>. <a href="${base}devices">All devices</a></p>
</@l.page>
<#else>
<@l.page refresh=true>
  <h1><span class="dot<#if device.connected> on</#if>"></span>${device.id} <#if device.postQuantum><span class="pill pq">post-quantum</span></#if></h1>
  <p class="sub"><#if device.connected>Connected for ${device.connectedFor} from <code>${device.peer}</code> as <code>${device.virtualIp}</code><#else>Not connected</#if> &middot; <a href="${base}api/v1/clients/${device.id?url}/mobileconfig">${device.id}.mobileconfig</a></p>

  <h2>Last 24 hours <span class="muted">&middot; <span class="down-key">${device.downDay} down</span>, <span class="up-key">${device.upDay} up</span><#if device.latencyTypical?has_content>, <span class="rtt-key">latency</span></#if></span></h2>
  <@l.chart line=device.traffic chart=chart big=true/>
  <div class="axis"><span>24 hours ago</span><span>18h</span><span>12h</span><span>6h</span><span>now</span></div>

  <div class="grid">
    <div>
      <h2>Since startup</h2>
      <table>
        <tr><td class="label">Down / up</td><td>${device.downTotal} / ${device.upTotal}</td></tr>
        <tr><td class="label">Packets down / up</td><td>${packets}</td></tr>
        <tr><td class="label">Latency</td><td><#if device.latency?has_content><span class="rtt-key">${device.latency}</span> now<#else><span class="muted">no recent TCP traffic</span></#if><#if device.latencyTypical?has_content>, typically ${device.latencyTypical}</#if><br><span class="muted">lowest TCP round trip to the device each minute</span></td></tr>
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

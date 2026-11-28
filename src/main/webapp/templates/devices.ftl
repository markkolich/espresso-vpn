<#import "/templates/layout.ftl" as l>
<@l.page refresh=true>
  <h1>Devices</h1>
  <p class="sub">Each device's profile holds its keys: install it on that device only.</p>
  <#if view.devices?has_content>
  <div class="devices">
    <#list view.devices as d>
    <div class="device">
      <div class="device-head">
        <span><span class="dot<#if d.connected> on</#if>"></span><a href="${base}devices/${d.id?url}"><strong>${d.id}</strong></a></span>
        <#if d.postQuantum><span class="pill pq">post-quantum</span></#if>
        <span class="totals"><a href="${base}api/v1/clients/${d.id?url}/mobileconfig">${d.id}.mobileconfig</a></span>
      </div>
      <div class="details">
        <span><#if d.connected><span class="ok">connected</span> ${d.connectedFor} as <code>${d.virtualIp}</code> from <code>${d.peer}</code><#else><span class="muted">not connected</span></#if></span>
        <span>since startup <span class="down-key">${d.downTotal} down</span>, <span class="up-key">${d.upTotal} up</span></span>
        <#if d.latency?has_content><span>latency <span class="rtt-key">${d.latency}</span><#if d.latencyTypical?has_content>, typically ${d.latencyTypical}</#if></span></#if>
        <#if d.internetLatency?has_content><span>internet <span class="net-key">${d.internetLatency}</span><#if d.internetTypical?has_content>, typically ${d.internetTypical}</#if></span></#if>
        <#if d.retransmitted?has_content><span>retransmitted <span class="loss-key">${d.retransmitted}</span></span></#if>
        <#if d.connectionsOpen gt 0 || d.connectionsOpened gt 0><span>${d.connectionsOpen?c} TCP open, ${d.connectionsOpened?c} opened in 24 hours</span></#if>
        <#if d.mix?has_content><span><#list d.mix as m>${m.name} ${m.percent}<#sep>, </#sep></#list></span></#if>
        <span>${d.connections?c} connection<#if d.connections != 1>s</#if></span>
        <#if d.authFailures gt 0><span class="warn">${d.authFailures?c} failed login<#if d.authFailures != 1>s</#if></span></#if>
      </div>
    </div>
    </#list>
  </div>
  <#else>
  <p class="muted">No devices are configured in <code>espresso.clients</code>.</p>
  </#if>
</@l.page>

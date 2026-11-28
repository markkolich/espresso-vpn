<#import "/templates/layout.ftl" as l>
<@l.page refresh=true>
  <h1>Overview</h1>
  <p class="sub">${view.connected?c} of ${view.devices?size} devices connected &middot; up ${view.uptime} &middot; build ${view.build}</p>

  <div class="tiles">
    <#list view.tiles as t>
    <div class="tile"><div class="tile-label">${t.label}</div><div class="tile-value">${t.value} <span class="tile-unit">${t.unit}</span></div><#if t.detail?has_content><div class="tile-detail">${t.detail}</div></#if></div>
    </#list>
  </div>

  <div class="total-head">
    <strong>All devices</strong><span class="muted">last 24 hours</span>
    <span class="totals"><span class="down-key">${view.totalDown} down</span> &middot; <span class="up-key">${view.totalUp} up</span></span>
  </div>
  <@l.chart line=view.total chart=view.totalChart size="total"/>
  <div class="axis"><span>24 hours ago</span><span>12 hours ago</span><span>now</span></div>

  <#if view.warnings?has_content>
  <div class="warnings">
    <#list view.warnings as w><p>⚠️ ${w} &middot; <a href="${base}activity">see activity</a></p></#list>
  </div>
  </#if>

  <h2>Devices <span class="muted">&middot; last 24 hours, <span class="down-key">down</span>, <span class="up-key">up</span>, and latency <span class="rtt-key">to the device</span> and <span class="net-key">to the internet</span></span></h2>
  <#if view.devices?has_content>
  <div class="devices">
    <#list view.devices as d>
    <div class="device">
      <div class="device-head">
        <span><span class="dot<#if d.connected> on</#if>"></span><a href="${base}devices/${d.id?url}"><strong>${d.id}</strong></a></span>
        <#if d.postQuantum><span class="pill pq">post-quantum</span></#if>
        <span class="totals"><span class="down-key">${d.downDay} down</span> &middot; <span class="up-key">${d.upDay} up</span><#if d.latency?has_content> &middot; <span class="rtt-key" title="Latency to the device">${d.latency}</span></#if><#if d.internetLatency?has_content> &middot; <span class="net-key" title="Latency to the internet">${d.internetLatency}</span></#if></span>
      </div>
      <@l.chart line=d.traffic chart=view.chart/>
    </div>
    </#list>
    <div class="axis"><span>24 hours ago</span><span>12 hours ago</span><span>now</span></div>
  </div>
  <#else>
  <p class="muted">No devices are configured in <code>espresso.clients</code>.</p>
  </#if>

  <h2>Recent activity</h2>
  <#if view.events?has_content>
  <@l.events list=view.events/>
  <p><a href="${base}activity">All activity</a></p>
  <#else>
  <p class="muted">Nothing since the server started.</p>
  </#if>
</@l.page>

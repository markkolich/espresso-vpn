<#import "/templates/layout.ftl" as l>
<@l.page>
  <h1>Diagnostics</h1>
  <div class="grid">
    <div>
      <h2>Server</h2>
      <table>
        <#list server as row>
        <tr><td class="label">${row.label}</td><td><code>${row.value}</code></td></tr>
        </#list>
      </table>
      <h2>APIs</h2>
      <table>
        <tr><td class="label">Status and counters</td><td><a href="${base}api/v1/status">api/v1/status</a></td></tr>
        <tr><td class="label">Connections (IKE SAs)</td><td><a href="${base}api/v1/sas">api/v1/sas</a></td></tr>
        <tr><td class="label">Activity</td><td><a href="${base}api/v1/events">api/v1/events</a></td></tr>
        <tr><td class="label">Configuration</td><td><a href="${base}api/v1/config">api/v1/config</a></td></tr>
        <tr><td class="label">Devices</td><td><a href="${base}api/v1/clients">api/v1/clients</a></td></tr>
        <tr><td class="label">Prometheus</td><td><a href="${base}metrics">metrics</a></td></tr>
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
</@l.page>

<#--
  A device's open connections: the table on its page, and the fragment the page fetches every
  couple of seconds to keep it live. Each row carries its raw numbers as data attributes, from
  which the page works out each connection's rate and sorts the table.
  Each sentence stays on one line: the minifier strips line breaks.
-->
<#macro table open>
<p class="note"><#if open.connected><span class="live-dot"></span></#if>${open.summary}</p>
<#if open.connections?has_content>
<div class="scroll">
<table class="conns">
  <thead>
    <tr><th data-sort="host">Server</th><th data-sort="rate" class="num">Now</th><th data-sort="total" class="num"><span class="down-key">Down</span> / <span class="up-key">up</span></th><th data-sort="server" class="num">Latency</th><th data-sort="age" class="num">Age</th></tr>
  </thead>
  <tbody>
    <#list open.connections as c>
    <tr data-id="${c.id}" data-host="${c.host?has_content?then(c.host, c.destination)}" data-down="${c.downBytes?c}" data-up="${c.upBytes?c}" data-server="${c.serverMicros?c}" data-age="${c.ageSeconds?c}" data-rate="0"<#if c.state != "open"> class="muted"</#if>>
      <td><span class="pill ${c.style}-pill">${c.protocol}</span> <#if c.host?has_content><strong>${c.host}</strong><#else><code>${c.destination}</code></#if><br><span class="muted"><#if c.host?has_content><code>${c.destination}</code> &middot; ${c.hostSource}<#else>no name</#if><#if c.state != "open"> &middot; ${c.state}</#if></span></td>
      <td class="num rate">&ndash;</td>
      <td class="num"><span class="down-key">${c.down}</span><br><span class="up-key">${c.up}</span></td>
      <td class="num"><#if c.latency?has_content><span class="rtt-key">${c.latency}</span><#else>&ndash;</#if><br><#if c.server?has_content><span class="net-key">${c.server}</span><#else>&ndash;</#if><#if c.retransmitted?has_content><br><span class="loss-key">${c.retransmitted} resent</span></#if></td>
      <td class="num">${c.age}<br><span class="muted">idle ${c.idle}</span></td>
    </tr>
    </#list>
  </tbody>
</table>
</div>
</#if>
</#macro>

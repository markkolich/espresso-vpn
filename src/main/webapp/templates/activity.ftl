<#import "/templates/layout.ftl" as l>
<@l.page refresh=true>
  <h1>Activity</h1>
  <p class="sub">Connections and failed logins since the server started, newest first. Kept in memory only. JSON: <a href="${base}api/v1/events">api/v1/events</a></p>
  <#if view.events?has_content>
  <@l.events list=view.events/>
  <#else>
  <p class="muted">Nothing since the server started.</p>
  </#if>
</@l.page>

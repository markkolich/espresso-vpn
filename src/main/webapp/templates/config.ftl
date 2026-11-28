<#import "/templates/layout.ftl" as l>
<@l.page>
  <h1>Configuration</h1>
  <p class="sub">Settings marked with their file are set there; the rest are Espresso's defaults. Changes take a restart, and profile settings a reinstalled profile. JSON: <a href="${base}api/v1/config">api/v1/config</a></p>
  <div class="grid">
    <#list view.sections as section>
    <div>
      <h3>${section.name}</h3>
      <table>
        <#list section.settings as setting>
        <tr<#if setting.source != "default"> class="set"</#if>>
          <td class="name">${setting.label}<br><code class="key">${setting.key}</code></td>
          <td><code>${setting.value}</code><#if setting.source != "default"> <span class="pill src">${setting.source}</span></#if></td>
        </tr>
        </#list>
      </table>
    </div>
    </#list>
  </div>
</@l.page>

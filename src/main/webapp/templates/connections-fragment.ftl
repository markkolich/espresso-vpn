<#import "/templates/connections.ftl" as c>
<#if missing??>
<p class="muted">No device <code>${missing}</code> in <code>espresso.clients</code>.</p>
<#else>
<@c.table open=view/>
</#if>

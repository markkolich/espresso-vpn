<script setup>
import { api, links } from '../api.js';
import { PAGE_REFRESH_MILLIS, usePoll } from '../poll.js';
import PageState from '../components/PageState.vue';

// The gateway's TCP ports that espresso.network.forwards relays to services on this host or the
// local network, and how much each is used.
const { data: view, error } = usePoll(api.forwarding, PAGE_REFRESH_MILLIS);
</script>

<template>
  <h1>Forwarding</h1>
  <p class="sub">The gateway's ports relayed to services on this server or the local network, for devices on the VPN. Configured in espresso.network.forwards. JSON: <a :href="links.api('/forwarding')">api/v1/forwarding</a></p>
  <PageState :data="view" :error="error">
    <div v-if="view.forwards.length" class="scroll">
      <table class="forwards">
        <thead>
          <tr><th>Forward</th><th>On the VPN</th><th>Goes to</th><th>For</th><th class="num">Open</th><th class="num">Since startup</th><th class="num">Refused</th></tr>
        </thead>
        <tbody>
          <tr v-for="f in view.forwards" :key="f.gateway">
            <td><a v-if="f.link" :href="f.link" target="_blank" rel="noopener noreferrer">{{ f.name }}</a><template v-else>{{ f.name }}</template></td>
            <td><a v-if="f.link" :href="f.link" target="_blank" rel="noopener noreferrer"><code>{{ f.gateway }}</code></a><code v-else>{{ f.gateway }}</code></td>
            <td><code>{{ f.to }}</code></td>
            <td>{{ f.devices }}</td>
            <td class="num">{{ f.open }}</td>
            <td class="num">{{ f.opened }}</td>
            <td class="num">{{ f.refused }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-else class="muted">Nothing is forwarded. Add ports to espresso.network.forwards to reach services on this server, e.g. <code>{ port = 8084, to = "127.0.0.1:8084", name = "Kona", path = "/kona/" }</code>, at http://{{ view.gateway }}:8084/kona/ from a device on the VPN.</p>
    <p class="note">Connections are relayed as they are, so HTTPS runs end to end (its certificate won't name the gateway). Refused counts connections from devices a forward isn't for.</p>
  </PageState>
</template>

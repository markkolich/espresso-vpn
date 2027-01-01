<script setup>
import { computed, ref } from 'vue';
import { useRoute } from 'vue-router';
import { api, links } from '../api.js';
import { LIVE_REFRESH_MILLIS, PAGE_REFRESH_MILLIS, usePoll } from '../poll.js';
import ChartAxis from '../components/ChartAxis.vue';
import ConnectionsTable from '../components/ConnectionsTable.vue';
import EventsTable from '../components/EventsTable.vue';
import PageState from '../components/PageState.vue';
import TrafficChart from '../components/TrafficChart.vue';

// The router remounts this view for each device (App.vue keys it by path), so the id is fixed.
const route = useRoute();
const id = route.params.id;

const { data: view, error, reload } = usePoll(() => api.device(id), PAGE_REFRESH_MILLIS);
// The open connections refresh on their own, faster; until their first load, the page's copy.
const { data: live } = usePoll(() => api.connections(id), LIVE_REFRESH_MILLIS, { report: false });

const missing = computed(() => error.value && error.value.status === 404);
const device = computed(() => view.value && view.value.device);
const open = computed(() => live.value || (view.value && view.value.openConnections));

// The open tab is in the URL (?tab=refused), so a reload or a link keeps it; the first has none.
const tabs = computed(() => [
  { key: 'traffic', label: 'Traffic' },
  { key: 'activity', label: 'Activity' },
  { key: 'connections', label: 'Connections', count: open.value && open.value.connections.length },
  { key: 'refused', label: 'Refused', count: open.value && open.value.refused.length },
  { key: 'details', label: 'Details' },
]);
const tab = computed(() => (tabs.value.some((t) => t.key === route.query.tab) ? route.query.tab : 'traffic'));
const tabLink = (key) => ({ query: key === 'traffic' ? {} : { tab: key } });

// Disabling and enabling the device: the switch shows the server's state, so a refusal (or a
// cancel) leaves it where it was, and the page reloads to show what changed.
const saving = ref(false);
const saveError = ref(null);

async function setEnabled(event) {
  const enabled = event.target.checked;
  event.target.checked = !enabled;
  if (!enabled && !window.confirm('Are you sure you want to disable this device?')) {
    return;
  }
  saving.value = true;
  saveError.value = null;
  try {
    // Shown at once: a refresh already under way may have loaded the state from before.
    const result = await api.setEnabled(id, enabled);
    if (view.value) {
      view.value.device.enabled = result.enabled;
    }
  } catch (e) {
    saveError.value = e.message;
  } finally {
    saving.value = false;
  }
  await reload();
}
</script>

<template>
  <template v-if="missing">
    <h1>Not found</h1>
    <p class="sub">No device <code>{{ id }}</code> in <code>espresso.clients</code>. <router-link :to="{ name: 'devices' }">All devices</router-link></p>
  </template>
  <template v-else>
    <h1><span :class="['dot', { on: device && device.connected }]"></span>{{ id }} <span v-if="device && device.postQuantum" class="pill pq" title="Post-quantum preshared key">PQ</span> <span v-if="device && !device.enabled" class="pill disabled" title="Refused until enabled again or Espresso restarts">Disabled</span></h1>
    <PageState :data="view" :error="error">
      <p class="enable">
        <label class="switch">
          <input type="checkbox" role="switch" :checked="device.enabled" :disabled="saving" @change="setEnabled">
          <span class="track"></span>
          <span>{{ device.enabled ? 'Enabled' : 'Disabled' }}</span>
        </label>
        <span v-if="!device.enabled" class="warn">Refused, even with the right keys, until you enable it again or Espresso restarts.</span>
      </p>
      <p v-if="saveError" class="warnings">{{ saveError }}</p>
      <p class="sub"><template v-if="device.connected">Connected for {{ device.connectedFor }} from <code>{{ device.peer }}</code> as <code>{{ device.virtualIp }}</code></template><template v-else-if="!device.enabled">Disabled, not connected</template><template v-else>Not connected</template> &middot; <a :href="links.mobileconfig(id)">{{ id }}.mobileconfig</a></p>

      <nav class="tabs" :aria-label="`${id}'s page`">
        <!-- The tabs differ only by query, which the router doesn't count: it would mark them all as the current page. -->
        <router-link v-for="t in tabs" :key="t.key" :to="tabLink(t.key)" :class="{ active: tab === t.key }" :aria-current="tab === t.key ? 'page' : undefined">{{ t.label }}<span v-if="t.count" class="count">{{ t.count }}</span></router-link>
      </nav>

      <template v-if="tab === 'traffic'">
        <h2>Last 24 hours <span class="muted">&middot; <span class="down-key">{{ device.downDay }} down</span>, <span class="up-key">{{ device.upDay }} up</span><template v-if="device.latencyTypical">, latency <span class="rtt-key">to the device</span></template><template v-if="device.internetTypical">{{ device.latencyTypical ? ' and' : ', latency' }} <span class="net-key">to the internet</span></template></span></h2>
        <TrafficChart :line="device.traffic" :chart="view.chart" size="big" />
        <ChartAxis detailed />

        <h2>Roaming <span class="muted">&middot; <span class="switch-key">network switches</span> up, <span class="login-key">new logins</span> down</span></h2>
        <svg class="chart strip" :viewBox="`0 0 ${view.strip.width} ${view.strip.height}`" preserveAspectRatio="none" role="img" :aria-label="view.roaming.summary">
          <title>{{ view.roaming.summary }}</title>
          <path class="base" :d="`M0,${view.strip.height / 2} H${view.strip.width}`" />
          <path v-if="view.roaming.switches" class="switches" :d="view.roaming.switches" />
          <path v-if="view.roaming.logins" class="logins" :d="view.roaming.logins" />
        </svg>
        <p class="note">{{ view.roaming.summary }}.<template v-if="view.roaming.silences"> Silent before those logins: {{ view.roaming.silences }}.</template> At a switch the tunnel followed the device to another network; at a new login it had to start over, and its open connections closed. A long silence means the network went dead, or the device was idle.</p>

        <h2>Retransmissions <span class="muted">&middot; <span class="loss-key">share of TCP data resent to the device</span></span></h2>
        <svg class="chart strip" :viewBox="`0 0 ${view.strip.width} ${view.strip.height}`" preserveAspectRatio="none" role="img" :aria-label="view.loss.summary">
          <title>{{ view.loss.summary }}</title>
          <path class="base" :d="`M0,${view.strip.height - 1} H${view.strip.width}`" />
          <path v-if="view.loss.bars" class="loss" :d="view.loss.bars" />
        </svg>
        <p class="note">{{ view.loss.summary }}. Data the device didn't acknowledge in time, so Espresso sent it again: loss on the device's link, usually cellular or weak Wi-Fi.</p>

        <h2>Traffic mix <span class="muted">&middot; last 24 hours, both ways</span></h2>
        <template v-if="device.mix && device.mix.length">
          <div class="mix"><span v-for="m in device.mix" :key="m.name" :class="m.style" :style="{ width: m.width }" :title="`${m.name}: ${m.percent}, ${m.bytes}`"></span></div>
          <div class="mix-legend"><span v-for="m in device.mix" :key="m.name"><span :class="['swatch', m.style]"></span>{{ m.name }} {{ m.percent }} <span class="muted">{{ m.bytes }}</span></span></div>
          <p class="note">QUIC is UDP to port 443: HTTP/3, which much of an iPhone's traffic uses.</p>
        </template>
        <p v-else class="muted">No traffic in the last 24 hours.</p>

        <h2>TCP connections <span class="muted">&middot; <span class="conn-key">open</span>, and bars of opened per minute</span></h2>
        <svg class="chart strip" :viewBox="`0 0 ${view.strip.width} ${view.strip.height}`" preserveAspectRatio="none" role="img" :aria-label="view.connections.summary">
          <title>{{ view.connections.summary }}</title>
          <path class="base" :d="`M0,${view.strip.height - 1} H${view.strip.width}`" />
          <path v-if="view.connections.opened" class="opened" :d="view.connections.opened" />
          <polyline class="conn" :points="view.connections.open" />
        </svg>
        <p class="note">{{ view.connections.summary }}.</p>
      </template>
      <div v-else-if="tab === 'activity'" class="tab">
        <EventsTable v-if="view.events.length" :events="view.events" :show-client="false" />
        <p v-else class="muted">Nothing since the server started.</p>
      </div>
      <div v-else-if="tab === 'connections'" class="tab">
        <ConnectionsTable :open="open" />
        <p class="note">Open right now, updated live. Names come from each connection's TLS server name, else from what the device looked up in DNS. Latency is the lowest round trip <span class="rtt-key">to the device</span>, and how long connecting <span class="net-key">to the server</span> took. Tap a heading to sort.</p>
      </div>
      <div v-else-if="tab === 'refused'" class="tab">
        <div v-if="open && open.refused && open.refused.length" class="scroll">
          <table class="refused">
            <thead>
              <tr><th>Last</th><th>Protocol</th><th>Destination</th><th>Why</th><th class="num">Times</th></tr>
            </thead>
            <tbody>
              <tr v-for="r in open.refused" :key="`${r.protocol}-${r.destination}-${r.reason}`">
                <td class="label">{{ r.when }}</td>
                <td>{{ r.protocol }}</td>
                <td><template v-if="r.host"><strong class="host">{{ r.host }}</strong><br><code class="muted">{{ r.destination }}</code></template><code v-else>{{ r.destination }}</code></td>
                <td>{{ r.reason }}</td>
                <td class="num">{{ r.count }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="muted">Nothing refused since the server started.</p>
        <p class="note">Packets Espresso didn't relay, newest first, updated live: the last 50 kinds, by protocol, destination and reason; a repeat moves to the top and counts again. Nothing records what they contained.</p>
      </div>
      <div v-else class="grid">
        <div>
          <h2>Since startup</h2>
          <table>
            <tr><td class="label">Down / up</td><td>{{ device.downTotal }} / {{ device.upTotal }}</td></tr>
            <tr><td class="label">Packets down / up</td><td>{{ view.packets }}</td></tr>
            <tr>
              <td class="label">Latency</td>
              <td><template v-if="device.latency"><span class="rtt-key">{{ device.latency }}</span> now</template><span v-else class="muted">no recent TCP traffic</span><template v-if="device.latencyTypical">, typically {{ device.latencyTypical }}</template><br><span class="muted">lowest TCP round trip to the device each minute</span></td>
            </tr>
            <tr>
              <td class="label">Internet latency</td>
              <td><template v-if="device.internetLatency"><span class="net-key">{{ device.internetLatency }}</span> now</template><span v-else class="muted">no recent connections</span><template v-if="device.internetTypical">, typically {{ device.internetTypical }}</template><br><span class="muted">quickest TCP connect from Espresso to a server each minute</span></td>
            </tr>
            <tr>
              <td class="label">Retransmitted</td>
              <td><template v-if="device.retransmitted"><span class="loss-key">{{ device.retransmitted }}</span> of TCP data, last 24 hours</template><span v-else class="muted">too little TCP data to tell</span></td>
            </tr>
            <tr><td class="label">TCP connections</td><td>{{ device.connectionsOpen }} open, {{ device.connectionsOpened }} opened in 24 hours</td></tr>
            <tr><td class="label">Connections</td><td>{{ device.connections }}</td></tr>
            <tr><td class="label">Auth failures</td><td><span v-if="device.authFailures > 0" class="warn">{{ device.authFailures }}</span><template v-else>0</template></td></tr>
          </table>
        </div>
        <div v-for="(sa, i) in view.sas" :key="i">
          <h2>IKE SA <span class="muted">&middot; {{ sa.state }}</span></h2>
          <table>
            <tr><td class="label">Virtual IP</td><td><code>{{ sa.virtualIp }}</code></td></tr>
            <tr><td class="label">From</td><td><code>{{ sa.peer }}</code></td></tr>
            <tr><td class="label">IKE</td><td><code>{{ sa.suite }}</code></td></tr>
            <tr><td class="label">MOBIKE</td><td>{{ sa.mobike }}</td></tr>
            <tr><td class="label">Post-quantum</td><td :class="{ ok: sa.postQuantum === 'yes' }">{{ sa.postQuantum }}</td></tr>
            <tr><td class="label">Up / idle</td><td>{{ sa.age }} / {{ sa.idle }}</td></tr>
            <tr v-for="t in sa.tunnels" :key="t.spis" :class="{ muted: t.retired }">
              <td class="label">Tunnel<template v-if="t.retired"> (retired)</template></td>
              <td><code>{{ t.spis }}</code> <code>{{ t.suite }}</code><br>in {{ t.in }}, out {{ t.out }}</td>
            </tr>
          </table>
        </div>
      </div>
    </PageState>
  </template>
</template>

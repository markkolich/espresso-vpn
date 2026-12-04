<script setup>
import { api, links } from '../api.js';
import { PAGE_REFRESH_MILLIS, usePoll } from '../poll.js';
import DeviceName from '../components/DeviceName.vue';
import PageState from '../components/PageState.vue';

const { data: view, error } = usePoll(api.devices, PAGE_REFRESH_MILLIS);

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
</script>

<template>
  <h1>Devices</h1>
  <p class="sub">Each device's profile holds its keys: install it on that device only.</p>
  <PageState :data="view" :error="error">
    <div v-if="view.devices.length" class="devices">
      <div v-for="d in view.devices" :key="d.id" :class="['device', { disabled: d.enabled === false }]">
        <div class="device-head">
          <DeviceName :device="d" />
          <span class="totals"><a :href="links.mobileconfig(d.id)">{{ d.id }}.mobileconfig</a></span>
        </div>
        <div class="details">
          <span v-if="d.connected"><span class="ok">connected</span> {{ d.connectedFor }} as <code>{{ d.virtualIp }}</code> from <code>{{ d.peer }}</code></span>
          <span v-else-if="d.enabled === false" class="warn">disabled, refused until enabled again or Espresso restarts</span>
          <span v-else class="muted">not connected</span>
          <span>since startup <span class="down-key">{{ d.downTotal }} down</span>, <span class="up-key">{{ d.upTotal }} up</span></span>
          <span v-if="d.latency">latency <span class="rtt-key">{{ d.latency }}</span><template v-if="d.latencyTypical">, typically {{ d.latencyTypical }}</template></span>
          <span v-if="d.internetLatency">internet <span class="net-key">{{ d.internetLatency }}</span><template v-if="d.internetTypical">, typically {{ d.internetTypical }}</template></span>
          <span v-if="d.retransmitted">retransmitted <span class="loss-key">{{ d.retransmitted }}</span></span>
          <span v-if="d.connectionsOpen > 0 || d.connectionsOpened > 0">{{ d.connectionsOpen }} TCP open, {{ d.connectionsOpened }} opened in 24 hours</span>
          <span v-if="d.mix && d.mix.length">{{ d.mix.map((m) => `${m.name} ${m.percent}`).join(', ') }}</span>
          <span>{{ plural(d.connections, 'connection') }}</span>
          <span v-if="d.authFailures > 0" class="warn">{{ plural(d.authFailures, 'failed login') }}</span>
        </div>
      </div>
    </div>
    <p v-else class="muted">No devices are configured in <code>espresso.clients</code>.</p>
  </PageState>
</template>

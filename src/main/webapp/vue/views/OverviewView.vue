<script setup>
import { api } from '../api.js';
import { PAGE_REFRESH_MILLIS, usePoll } from '../poll.js';
import ChartAxis from '../components/ChartAxis.vue';
import DeviceName from '../components/DeviceName.vue';
import EventsTable from '../components/EventsTable.vue';
import LiveThroughput from '../components/LiveThroughput.vue';
import PageState from '../components/PageState.vue';
import TrafficChart from '../components/TrafficChart.vue';

const { data: view, error } = usePoll(api.overview, PAGE_REFRESH_MILLIS);
</script>

<template>
  <h1>Overview</h1>
  <PageState :data="view" :error="error">
    <p class="sub">{{ view.connected }} of {{ view.devices.length }} devices connected &middot; up {{ view.uptime }} &middot; build {{ view.build }}</p>

    <div class="tiles">
      <div v-for="t in view.tiles" :key="t.label" class="tile">
        <div class="tile-label">{{ t.label }}</div>
        <div class="tile-value">{{ t.value }} <span class="tile-unit">{{ t.unit }}</span></div>
        <div v-if="t.detail" class="tile-detail">{{ t.detail }}</div>
      </div>
    </div>

    <LiveThroughput />

    <div class="total-head">
      <strong>All devices</strong><span class="muted">last 24 hours</span>
      <span class="totals"><span class="down-key">{{ view.totalDown }} down</span> &middot; <span class="up-key">{{ view.totalUp }} up</span></span>
    </div>
    <TrafficChart :line="view.total" :chart="view.totalChart" size="total" />
    <ChartAxis />

    <div v-if="view.warnings.length" class="warnings">
      <p v-for="w in view.warnings" :key="w">⚠️ {{ w }} &middot; <router-link :to="{ name: 'activity' }">see activity</router-link></p>
    </div>

    <h2>Devices <span class="muted">&middot; last 24 hours, <span class="down-key">down</span>, <span class="up-key">up</span>, and latency <span class="rtt-key">to the device</span> and <span class="net-key">to the internet</span></span></h2>
    <div v-if="view.devices.length" class="devices">
      <div v-for="d in view.devices" :key="d.id" class="device">
        <div class="device-head">
          <DeviceName :device="d" />
          <span class="totals"><span class="down-key">{{ d.downDay }} down</span> &middot; <span class="up-key">{{ d.upDay }} up</span><template v-if="d.latency"> &middot; <span class="rtt-key" title="Latency to the device">{{ d.latency }}</span></template><template v-if="d.internetLatency"> &middot; <span class="net-key" title="Latency to the internet">{{ d.internetLatency }}</span></template></span>
        </div>
        <TrafficChart :line="d.traffic" :chart="view.chart" />
      </div>
      <ChartAxis />
    </div>
    <p v-else class="muted">No devices are configured in <code>espresso.clients</code>.</p>

    <h2>Recent activity</h2>
    <template v-if="view.events.length">
      <EventsTable :events="view.events" />
      <p><router-link :to="{ name: 'activity' }">All activity</router-link></p>
    </template>
    <p v-else class="muted">Nothing since the server started.</p>
  </PageState>
</template>

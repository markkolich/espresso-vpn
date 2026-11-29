<script setup>
import { computed, ref, watch } from 'vue';

// A device's open connections, refreshed every couple of seconds by its page. From two loads in
// a row this works out each connection's current rate, and it sorts the rows by whichever heading
// was tapped: the same heading again reverses the order; a new one starts biggest first (A to Z
// for servers).
const props = defineProps({ open: { type: Object, required: true } });

const rates = ref(new Map());
const sortKey = ref('rate');
const descending = ref(true);

let previous = new Map();

const totalBytes = (c) => c.downBytes + c.upBytes;

watch(() => props.open, (open) => {
  const now = performance.now();
  const seen = new Map();
  const next = new Map();
  for (const c of open.connections) {
    const bytes = totalBytes(c);
    const before = previous.get(c.id);
    if (before && now > before.time) {
      next.set(c.id, Math.max(0, bytes - before.bytes) * 8000 / (now - before.time));
    }
    seen.set(c.id, { bytes, time: now });
  }
  previous = seen;
  rates.value = next;
}, { immediate: true });

const value = (c, key) => {
  switch (key) {
    case 'host': return c.host || c.destination;
    case 'rate': return rates.value.get(c.id) ?? 0;
    case 'total': return totalBytes(c);
    case 'server': return c.serverMicros;
    case 'age': return c.ageSeconds;
    default: return 0;
  }
};

const rows = computed(() => {
  const key = sortKey.value;
  const sorted = [...props.open.connections].sort((a, b) => (key === 'host'
    ? value(a, key).localeCompare(value(b, key))
    : value(a, key) - value(b, key)));
  return descending.value ? sorted.reverse() : sorted;
});

const sortBy = (key) => {
  descending.value = key === sortKey.value ? !descending.value : key !== 'host';
  sortKey.value = key;
};

const rateText = (bitsPerSecond) => {
  if (bitsPerSecond === undefined) {
    return '–';
  }
  if (bitsPerSecond >= 1e6) {
    return `${(bitsPerSecond / 1e6).toFixed(1)} Mbit/s`;
  }
  if (bitsPerSecond >= 1e3) {
    return `${Math.round(bitsPerSecond / 1e3)} kbit/s`;
  }
  return `${Math.round(bitsPerSecond)} bit/s`;
};

const headings = [
  { key: 'host', label: 'Server' },
  { key: 'rate', label: 'Now', num: true },
  { key: 'total', num: true },
  { key: 'server', label: 'Latency', num: true },
  { key: 'age', label: 'Age', num: true },
];
</script>

<template>
  <p class="note"><span v-if="open.connected" class="live-dot"></span>{{ open.summary }}</p>
  <div v-if="open.connections.length" class="scroll">
    <table class="conns">
      <thead>
        <tr>
          <th v-for="h in headings" :key="h.key" :class="{ num: h.num, sorted: sortKey === h.key }" @click="sortBy(h.key)">
            <template v-if="h.label">{{ h.label }}</template>
            <template v-else><span class="down-key">Down</span> / <span class="up-key">up</span></template>
          </th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="c in rows" :key="c.id" :class="{ muted: c.state !== 'open' }">
          <td>
            <span :class="['pill', `${c.style}-pill`]">{{ c.protocol }}</span>
            {{ ' ' }}<strong v-if="c.host">{{ c.host }}</strong><code v-else>{{ c.destination }}</code><br>
            <span class="muted"><template v-if="c.host"><code>{{ c.destination }}</code> &middot; {{ c.hostSource }}</template><template v-else>no name</template><template v-if="c.state !== 'open'"> &middot; {{ c.state }}</template></span>
          </td>
          <td class="num">{{ rateText(rates.get(c.id)) }}</td>
          <td class="num"><span class="down-key">{{ c.down }}</span><br><span class="up-key">{{ c.up }}</span></td>
          <td class="num">
            <span v-if="c.latency" class="rtt-key">{{ c.latency }}</span><template v-else>&ndash;</template><br>
            <span v-if="c.server" class="net-key">{{ c.server }}</span><template v-else>&ndash;</template>
            <template v-if="c.retransmitted"><br><span class="loss-key">{{ c.retransmitted }} resent</span></template>
          </td>
          <td class="num">{{ c.age }}<br><span class="muted">idle {{ c.idle }}</span></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

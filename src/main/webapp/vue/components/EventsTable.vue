<script setup>
defineProps({
  events: { type: Array, required: true },
  showClient: { type: Boolean, default: true },
});
</script>

<template>
  <div class="scroll">
    <table>
      <thead>
        <tr>
          <th>When</th>
          <th v-if="showClient">Device</th>
          <th>What</th>
          <th>From</th>
          <th>Detail</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="(e, i) in events" :key="i">
          <td class="label">{{ e.time }}</td>
          <td v-if="showClient">
            <router-link v-if="e.device" :to="{ name: 'device', params: { id: e.client } }"><strong>{{ e.client }}</strong></router-link>
            <strong v-else>{{ e.client }}</strong>
          </td>
          <td :class="e.style">{{ e.what }}</td>
          <td><code>{{ e.peer }}</code></td>
          <td class="muted">{{ e.detail }}</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

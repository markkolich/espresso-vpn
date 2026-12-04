<script setup>
// A device's name, linking to its page, after a dot that's green while it's connected.
defineProps({ device: { type: Object, required: true } });
</script>

<template>
  <span><span :class="['dot', { on: device.connected }]"></span><router-link :to="{ name: 'device', params: { id: device.id } }"><strong>{{ device.id }}</strong></router-link></span>
  <span v-if="device.postQuantum" class="pill pq" title="Post-quantum preshared key">PQ</span>
  <span v-if="device.enabled === false" class="pill disabled" title="Disabled on its page: refused until enabled again or Espresso restarts">Disabled</span>
</template>

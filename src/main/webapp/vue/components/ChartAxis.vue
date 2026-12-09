<script setup>
// The time labels under a 24-hour chart.
defineProps({ detailed: { type: Boolean, default: false } });
</script>

<template>
  <div class="axis">
    <template v-if="detailed"><span>-24h</span><span>-18h</span><span>-12h</span><span>-6h</span><span>now</span></template>
    <template v-else><span>-24h</span><span>-12h</span><span>now</span></template>
  </div>
</template>

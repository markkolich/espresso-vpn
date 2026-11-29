<script setup>
// A device's (or every device's) traffic: down and up as lines, and latency to the device and to
// the internet as dashed and dotted lines. The server draws the lines (View.Sparkline) for the
// chart size it names (View.Chart); this only scales them to the page's width.
defineProps({
  line: { type: Object, required: true },
  chart: { type: Object, required: true },
  size: { type: String, default: '' },
});
</script>

<template>
  <svg :class="['chart', size]" :viewBox="`0 0 ${chart.width} ${chart.height}`" preserveAspectRatio="none" role="img" :aria-label="line.summary">
    <title>{{ line.summary }}</title>
    <polyline class="up" :points="line.up" />
    <polyline class="down" :points="line.down" />
    <path v-if="line.internet" class="net" :d="line.internet" />
    <path v-if="line.latency" class="rtt" :d="line.latency" />
  </svg>
</template>

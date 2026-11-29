<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { api } from '../api.js';
import { rate } from '../format.js';
import { LIVE_THROUGHPUT_MILLIS, usePoll } from '../poll.js';

// Every device's traffic together, each second of the last minute, scrolling continuously.
//
// Each response is the last 62 complete seconds, numbered by the server. Rather than animate when
// a response happens to land (polls aren't exactly a second apart, which jitters), the chart is
// drawn every frame for a clock: it works out where the server's seconds fall on this browser's
// clock and shows them DELAY_SECONDS behind, so the next second has always arrived before it
// scrolls into view. Coordinates are in CSS pixels at the chart's real size and snapped to device
// pixels, so the step lines (all horizontal or vertical) stay sharp while they move.

const VISIBLE = 60;
const HEIGHT = 96;
const TOP = 8; // room above the highest step
const DELAY_SECONDS = 2;
const MIN_SCALE = 100_000; // so a quiet tunnel is a low line, not a full-height one
const LINE_WIDTH = 1.5;
const SCALE_EASING = 6; // per second: about 0.4 s to settle on a new scale
const KEEP = 70; // seconds of samples kept

const { data: live } = usePoll(api.throughput, LIVE_THROUGHPUT_MILLIS, { report: false });

const box = ref(null);
const width = ref(0);
const area = ref(null);
const downLine = ref(null);
const upLine = ref(null);
const baseline = ref(null);
const shown = ref(null); // the rates at the right edge, for the header
const scaleLabel = ref(MIN_SCALE);

const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
const samples = new Map(); // server second -> [down, up], bits per second
let origin = null; // where the server's second 0 began, on performance.now()'s clock
let newest = null;
let scale = MIN_SCALE;
let frame = 0;
let last = 0;

watch(live, (response) => {
  if (!response) {
    return;
  }
  // The newest second is complete, so it ended at or before now: its end bounds where second 0
  // began. The earliest-arriving responses give the tightest bound. A server restart renumbers
  // the seconds, which shows up as a far-off estimate: start again.
  const estimate = performance.now() - 1000 * (response.second + 1);
  if (origin === null || Math.abs(estimate - origin) > 3000) {
    origin = estimate;
    samples.clear();
  } else {
    origin = Math.min(origin, estimate);
  }
  const first = response.second - response.down.length + 1;
  response.down.forEach((down, i) => samples.set(first + i, [down, response.up[i]]));
  newest = response.second;
  for (const second of samples.keys()) {
    if (second < newest - KEEP) {
      samples.delete(second);
    }
  }
});

// The smallest 1, 2 or 5 times a power of ten at or above bits.
function niceCeiling(bits) {
  const power = 10 ** Math.floor(Math.log10(bits));
  return [1, 2, 5, 10].map((m) => m * power).find((nice) => nice >= bits);
}

function draw(now) {
  frame = requestAnimationFrame(draw);
  const elapsed = last ? Math.min(1, (now - last) / 1000) : 1;
  last = now;
  if (origin === null || !width.value) {
    return;
  }
  // The right edge, in server seconds: behind the clock, and never past what has arrived.
  const right = reducedMotion.matches ? newest + 1
    : Math.min((now - origin) / 1000 - DELAY_SECONDS, newest + 1);
  const left = right - VISIBLE;
  const step = width.value / VISIBLE;
  const from = Math.floor(left);
  const to = Math.ceil(right);

  let max = MIN_SCALE;
  for (let s = from; s < to; s++) {
    const sample = samples.get(s);
    if (sample) {
      max = Math.max(max, sample[0], sample[1]);
    }
  }
  const target = niceCeiling(max * 1.1);
  scale = reducedMotion.matches ? target : scale + (target - scale) * Math.min(1, elapsed * SCALE_EASING);
  if (Math.abs(target - scale) < target / 1000) {
    scale = target;
  }
  if (scaleLabel.value !== target) {
    scaleLabel.value = target;
  }

  // A stroke an odd number of device pixels wide is centred on a half pixel, an even one on a
  // whole pixel; either way its edges land on pixel boundaries.
  const dpr = window.devicePixelRatio || 1;
  const stroke = Math.max(1, Math.round(LINE_WIDTH * dpr));
  const half = stroke % 2 ? 0.5 : 0;
  const snap = (v) => (Math.round(v * dpr - half) + half) / dpr;
  const bottom = HEIGHT - stroke / dpr / 2;
  const y = (bits) => snap(bottom - (bits / scale) * (bottom - TOP));
  const x = (s) => snap((s - left) * step);

  // Up (or down) to each second's value, then across it.
  const floor = snap(bottom);
  let fill = `M${x(from)} ${floor}`;
  let down = '';
  let up = '';
  for (let s = from; s < to; s++) {
    const [d, u] = samples.get(s) || [0, 0];
    fill += ` V${y(d)} H${x(s + 1)}`;
    down += `${s === from ? `M${x(s)} ${y(d)}` : ` V${y(d)}`} H${x(s + 1)}`;
    up += `${s === from ? `M${x(s)} ${y(u)}` : ` V${y(u)}`} H${x(s + 1)}`;
  }
  area.value.setAttribute('d', `${fill} V${floor} Z`);
  downLine.value.setAttribute('d', down);
  upLine.value.setAttribute('d', up);
  baseline.value.setAttribute('d', `M0 ${floor} H${width.value}`);
  for (const line of [downLine.value, upLine.value, baseline.value]) {
    line.style.strokeWidth = `${stroke / dpr}px`;
  }

  const edge = samples.get(Math.ceil(right) - 1);
  if (edge && (!shown.value || shown.value[0] !== edge[0] || shown.value[1] !== edge[1])) {
    shown.value = edge;
  }
}

let resize = null;

onMounted(() => {
  resize = new ResizeObserver(([entry]) => {
    width.value = entry.contentRect.width;
  });
  resize.observe(box.value);
  frame = requestAnimationFrame(draw);
});

onBeforeUnmount(() => {
  cancelAnimationFrame(frame);
  resize.disconnect();
});
</script>

<template>
  <div class="live">
    <div class="total-head">
      <strong>Live</strong><span class="muted">all devices, last minute</span>
      <span v-if="shown" class="totals live-now">
        <span class="down-key">↓ {{ rate(shown[0]) }}</span>
        <span class="up-key">↑ {{ rate(shown[1]) }}</span>
      </span>
    </div>
    <div ref="box" class="live-chart">
      <svg :viewBox="`0 0 ${width || 1} ${HEIGHT}`" :height="HEIGHT" role="img"
           :aria-label="shown ? `Down ${rate(shown[0])}, up ${rate(shown[1])}` : 'Loading'">
        <defs>
          <linearGradient id="live-down-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stop-color="var(--down)" stop-opacity="0.35" />
            <stop offset="1" stop-color="var(--down)" stop-opacity="0.04" />
          </linearGradient>
        </defs>
        <path ref="area" fill="url(#live-down-fill)" />
        <path ref="baseline" class="live-base" />
        <path ref="downLine" class="live-line down" />
        <path ref="upLine" class="live-line up" />
      </svg>
      <span class="live-scale muted">{{ rate(scaleLabel).replace('.0 ', ' ') }}</span>
    </div>
    <div class="axis"><span>60 s ago</span><span>now</span></div>
  </div>
</template>

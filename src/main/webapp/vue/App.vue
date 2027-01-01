<script setup>
import { computed, provide, reactive } from 'vue';
import { useRoute } from 'vue-router';

const props = defineProps({ settings: { type: Object, required: true } });
provide('settings', props.settings);

// Each page's poller (poll.js) says when it last loaded, and how often it reloads.
const refresh = reactive({ updatedAt: null, intervalMillis: 0 });
provide('refresh', refresh);

const route = useRoute();

const sections = [
  { section: 'overview', label: 'Overview', to: { name: 'overview' } },
  { section: 'devices', label: 'Devices', to: { name: 'devices' } },
  { section: 'activity', label: 'Activity', to: { name: 'activity' } },
  { section: 'forwarding', label: 'Forwarding', to: { name: 'forwarding' } },
  { section: 'config', label: 'Configuration', to: { name: 'config' } },
  { section: 'diagnostics', label: 'Diagnostics', to: { name: 'diagnostics' } },
];

const updated = computed(() => refresh.updatedAt && refresh.updatedAt.toLocaleTimeString([], { hour12: false }));
</script>

<template>
  <header>
    <div class="bar">
      <router-link class="brand" :to="{ name: 'overview' }">☕️ Espresso VPN</router-link>
      <nav>
        <router-link v-for="s in sections" :key="s.section" :to="s.to" :class="{ active: route.meta.section === s.section }">{{ s.label }}</router-link>
      </nav>
    </div>
  </header>
  <main>
    <!-- Keyed by path, not the whole URL: a device's tabs (?tab=) are one page. -->
    <router-view :key="route.path" />
  </main>
  <footer>
    <p>Espresso {{ settings.version }} ({{ settings.buildNumber }})<template v-if="updated"> &middot; {{ updated }}</template><template v-if="refresh.intervalMillis > 0">, refreshes every {{ refresh.intervalMillis / 1000 }}s</template></p>
    <p>Crafted with ❤️ by <a href="https://mark.koli.ch/" target="_blank" rel="noopener noreferrer">Mark S. Kolich</a>.</p>
    <p>Espresso is free &amp; open-source on <a href="https://github.com/markkolich/espresso-vpn" target="_blank" rel="noopener noreferrer">GitHub</a>.</p>
  </footer>
</template>

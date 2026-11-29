<script setup>
import { api, links } from '../api.js';
import { PAGE_REFRESH_MILLIS, usePoll } from '../poll.js';
import PageState from '../components/PageState.vue';

const { data: view, error } = usePoll(api.diagnostics, PAGE_REFRESH_MILLIS);

const apis = [
  { label: 'Status and counters', paths: ['/status'] },
  { label: 'Connections (IKE SAs)', paths: ['/sas'] },
  { label: 'Activity', paths: ['/events'] },
  { label: 'Configuration', paths: ['/config'] },
  { label: 'Devices', paths: ['/clients'] },
  { label: 'These pages', paths: ['/overview', '/devices', '/activity', '/diagnostics'], note: 'devices/{id}' },
];
</script>

<template>
  <h1>Diagnostics</h1>
  <PageState :data="view" :error="error">
    <div class="grid">
      <div>
        <h2>Server</h2>
        <table>
          <tr v-for="row in view.server" :key="row.label"><td class="label">{{ row.label }}</td><td><code>{{ row.value }}</code></td></tr>
        </table>
        <h2>APIs</h2>
        <table>
          <tr v-for="a in apis" :key="a.label">
            <td class="label">{{ a.label }}</td>
            <td>
              <template v-for="(path, i) in a.paths" :key="path"><template v-if="i > 0">, </template><a :href="links.api(path)">api/v1{{ path }}</a></template>
              <template v-if="a.note"> (and <code>{{ a.note }}</code>)</template>
            </td>
          </tr>
          <tr><td class="label">Prometheus</td><td><a :href="links.metrics()">metrics</a></td></tr>
        </table>
      </div>
      <div>
        <h2>Counters since startup</h2>
        <table>
          <tr v-for="row in view.counters" :key="row.label"><td class="label">{{ row.label }}</td><td><code>{{ row.value }}</code></td></tr>
        </table>
      </div>
    </div>
  </PageState>
</template>

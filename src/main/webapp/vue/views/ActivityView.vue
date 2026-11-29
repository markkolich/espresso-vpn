<script setup>
import { api, links } from '../api.js';
import { PAGE_REFRESH_MILLIS, usePoll } from '../poll.js';
import EventsTable from '../components/EventsTable.vue';
import PageState from '../components/PageState.vue';

const { data: view, error } = usePoll(api.activity, PAGE_REFRESH_MILLIS);
</script>

<template>
  <h1>Activity</h1>
  <p class="sub">Connections and failed logins since the server started, newest first. Kept in memory only. JSON: <a :href="links.api('/events')">api/v1/events</a></p>
  <PageState :data="view" :error="error">
    <EventsTable v-if="view.events.length" :events="view.events" />
    <p v-else class="muted">Nothing since the server started.</p>
  </PageState>
</template>

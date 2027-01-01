import { createApp } from 'vue';
import { createRouter, createWebHistory } from 'vue-router';

import App from './App.vue';
import OverviewView from './views/OverviewView.vue';
import DevicesView from './views/DevicesView.vue';
import DeviceView from './views/DeviceView.vue';
import ActivityView from './views/ActivityView.vue';
import ForwardingView from './views/ForwardingView.vue';
import ConfigView from './views/ConfigView.vue';
import DiagnosticsView from './views/DiagnosticsView.vue';
import NotFoundView from './views/NotFoundView.vue';
import { configure } from './api.js';
import './style.css';

// The FreeMarker index page puts the server's settings on #app as data attributes.
const mount = document.getElementById('app');
const settings = {
  contextPath: mount.dataset.contextPath || '',
  version: mount.dataset.version,
  buildNumber: mount.dataset.buildNumber,
};
configure(settings.contextPath);

// meta.section is the navigation entry each page sits under; meta.title its window title.
const router = createRouter({
  history: createWebHistory(`${settings.contextPath}/`),
  routes: [
    { path: '/', name: 'overview', component: OverviewView, meta: { section: 'overview' } },
    { path: '/devices', name: 'devices', component: DevicesView, meta: { section: 'devices', title: 'Devices' } },
    {
      path: '/devices/:id',
      name: 'device',
      component: DeviceView,
      meta: { section: 'devices', title: (route) => route.params.id },
    },
    { path: '/activity', name: 'activity', component: ActivityView, meta: { section: 'activity', title: 'Activity' } },
    {
      path: '/forwarding',
      name: 'forwarding',
      component: ForwardingView,
      meta: { section: 'forwarding', title: 'Forwarding' },
    },
    { path: '/config', name: 'config', component: ConfigView, meta: { section: 'config', title: 'Configuration' } },
    {
      path: '/diagnostics',
      name: 'diagnostics',
      component: DiagnosticsView,
      meta: { section: 'diagnostics', title: 'Diagnostics' },
    },
    { path: '/:pathMatch(.*)*', name: 'not-found', component: NotFoundView, meta: { title: 'Not found' } },
  ],
  // A new page starts at the top; another tab of the same one (its query) stays where it is.
  scrollBehavior: (to, from, saved) => saved || (to.path === from.path ? false : { top: 0 }),
});
router.afterEach((to) => {
  const title = typeof to.meta.title === 'function' ? to.meta.title(to) : to.meta.title;
  document.title = title ? `${title} · Espresso VPN` : 'Espresso VPN';
});

createApp(App, { settings }).use(router).mount(mount);

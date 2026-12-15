import { createRouter, createWebHistory } from 'vue-router';
import { session } from './lib/session';

export const router = createRouter({
  history: createWebHistory(),
  scrollBehavior: () => ({ top: 0 }),
  routes: [
    { path: '/', component: () => import('./views/HomeView.vue') },
    { path: '/login', component: () => import('./views/AuthView.vue') },
    { path: '/register', component: () => import('./views/AuthView.vue') },
    {
      path: '/console',
      component: () => import('./components/AppShell.vue'),
      meta: { private: true },
      children: [
        { path: '', component: () => import('./views/OverviewView.vue') },
        { path: 'devices', component: () => import('./views/DevicesView.vue') },
        { path: 'credentials', component: () => import('./views/CredentialsView.vue') },
        { path: 'plans', component: () => import('./views/PlansView.vue') },
        { path: 'orders', component: () => import('./views/OrdersView.vue') },
      ],
    },
    {
      path: '/admin',
      component: () => import('./components/AppShell.vue'),
      meta: { private: true, admin: true },
      children: [
        { path: '', component: () => import('./views/AdminOverviewView.vue') },
        { path: 'users', component: () => import('./views/AdminView.vue') },
        { path: 'nodes', component: () => import('./views/AdminNodesView.vue') },
        { path: 'plans', component: () => import('./views/AdminPlansView.vue') },
        { path: 'orders', component: () => import('./views/AdminOrdersView.vue') },
      ],
    },
    { path: '/:pathMatch(.*)*', component: () => import('./views/NotFoundView.vue') },
  ],
});

router.beforeEach(async (to) => {
  if (!to.meta.private) return;
  try {
    await session.refresh();
  } catch {
    return { path: '/login', query: { service: 'unavailable', next: to.fullPath } };
  }
  if (!session.user.value) return { path: '/login', query: { next: to.fullPath } };
  if (to.meta.admin && session.user.value.role !== 'admin') return '/console';
});

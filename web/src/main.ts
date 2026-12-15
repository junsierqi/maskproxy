import { createApp } from 'vue';
import App from './App.vue';
import { router } from './router';
import { session } from './lib/session';
import './style.css';

window.addEventListener('maskproxy:unauthorized', () => {
  session.clear();
  void router.replace('/login');
});
createApp(App).use(router).mount('#app');

import { ref } from 'vue';
import { api, ApiError } from './api';
import type { User } from './types';

const user = ref<User | null>(null);
let pending: Promise<void> | null = null;

async function refresh(): Promise<void> {
  if (pending) return pending;
  pending = (async () => {
    try {
      user.value = (await api<{ user: User }>('/me')).user;
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 401) throw error;
      user.value = null;
    }
  })();
  try {
    await pending;
  } finally {
    pending = null;
  }
}

async function login(email: string, password: string): Promise<void> {
  user.value = (await api<{ user: User }>('/auth/login', 'POST', { email, password })).user;
}

async function logout(): Promise<void> {
  await api('/auth/logout', 'POST');
  user.value = null;
}

export const session = { user, refresh, login, logout, clear: () => (user.value = null) };

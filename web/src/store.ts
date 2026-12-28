import { create } from 'zustand';

export type AuthUser = { id: string; username: string; role: 'admin' | 'operator' | 'viewer'; display_name?: string };

type AuthState = {
  token: string | null;
  user: AuthUser | null;
  login: (token: string, user: AuthUser) => void;
  logout: () => void;
};

function readSavedUser(): AuthUser | null {
  try {
    const raw = localStorage.getItem('honeynet_user');
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      localStorage.removeItem('honeynet_user');
      return null;
    }
    return parsed as AuthUser;
  } catch {
    try { localStorage.removeItem('honeynet_user'); } catch { /* ignore storage errors */ }
    return null;
  }
}

function readSavedToken(): string | null {
  try {
    return localStorage.getItem('honeynet_token');
  } catch {
    return null;
  }
}

export const useAuth = create<AuthState>((set) => ({
  token: readSavedToken(),
  user: readSavedUser(),
  login: (token, user) => {
    localStorage.setItem('honeynet_token', token);
    localStorage.setItem('honeynet_user', JSON.stringify(user));
    set({ token, user });
  },
  logout: () => {
    localStorage.removeItem('honeynet_token');
    localStorage.removeItem('honeynet_user');
    set({ token: null, user: null });
  },
}));

export type ThemeMode = 'light' | 'dark';

type ThemeState = {
  mode: ThemeMode;
  setMode: (mode: ThemeMode) => void;
  toggle: () => void;
};

function savedTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem('honeynet_theme');
    if (saved === 'dark' || saved === 'light') return saved;
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
  } catch { /* ignore storage errors */ }
  return 'light';
}

export function applyTheme(mode: ThemeMode) {
  document.documentElement.dataset.theme = mode;
  document.documentElement.style.colorScheme = mode;
  if (mode === 'dark') document.body.setAttribute('arco-theme', 'dark');
  else document.body.removeAttribute('arco-theme');
}

export const useTheme = create<ThemeState>((set, get) => ({
  mode: savedTheme(),
  setMode: (mode) => {
    localStorage.setItem('honeynet_theme', mode);
    applyTheme(mode);
    set({ mode });
  },
  toggle: () => get().setMode(get().mode === 'light' ? 'dark' : 'light'),
}));

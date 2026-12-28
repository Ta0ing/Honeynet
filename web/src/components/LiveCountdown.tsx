import { useEffect, useMemo, useState, useSyncExternalStore, type ReactNode } from 'react';
import { formatRemainingTTL } from '../evolution';

// Single shared 1 Hz clock for all mounted <LiveCountdown /> leaves.
// Automatically stops when no listeners remain or while the tab is hidden.
let currentTick = Date.now();
let sharedTimer: number | undefined;
let listeningVisibility = false;
const listeners = new Set<() => void>();

function emitTick() {
  currentTick = Date.now();
  listeners.forEach((listener) => listener());
}

function stopTimer() {
  if (sharedTimer !== undefined) {
    window.clearInterval(sharedTimer);
    sharedTimer = undefined;
  }
}

function startTimer() {
  if (sharedTimer !== undefined || document.hidden || listeners.size === 0) return;
  sharedTimer = window.setInterval(emitTick, 1000);
}

function handleVisibilityChange() {
  if (document.hidden) {
    stopTimer();
  } else if (listeners.size > 0) {
    emitTick();
    startTimer();
  }
}

function subscribeClock(listener: () => void) {
  listeners.add(listener);
  if (!listeningVisibility) {
    document.addEventListener('visibilitychange', handleVisibilityChange);
    listeningVisibility = true;
  }
  currentTick = Date.now();
  startTimer();
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      stopTimer();
      if (listeningVisibility) {
        document.removeEventListener('visibilitychange', handleVisibilityChange);
        listeningVisibility = false;
      }
    }
  };
}

function getClockSnapshot() {
  return currentTick;
}

const LIVE_STATUSES = new Set(['active', 'pending', 'pending_confirm']);
const noopSubscribe = () => () => undefined;

function useLiveNow(active: boolean) {
  return useSyncExternalStore(
    active ? subscribeClock : noopSubscribe,
    getClockSnapshot,
    getClockSnapshot,
  );
}

export function LiveCountdown({
  expiresAt,
  status,
  serverNow,
  tabular = false,
}: {
  expiresAt?: string;
  status?: string;
  serverNow?: number;
  tabular?: boolean;
}) {
  const clockOffset = useMemo(
    () => (typeof serverNow === 'number' && Number.isFinite(serverNow) ? serverNow - Date.now() : 0),
    [serverNow],
  );
  const targetMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  const isCounting = (!status || LIVE_STATUSES.has(status))
    && Number.isFinite(targetMs)
    && targetMs > Date.now() + clockOffset;

  const nowMs = useLiveNow(isCounting);
  const text = formatRemainingTTL(expiresAt, status, nowMs + clockOffset);

  if (tabular) {
    return <span style={{ fontVariantNumeric: 'tabular-nums' }}>{text}</span>;
  }
  return <>{text}</>;
}

const MAX_TIMEOUT_MS = 2_147_483_647;

export function useIsExpired(expiresAt?: string, enabled = true): boolean {
  const targetMs = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  const valid = enabled && Number.isFinite(targetMs);
  const [expired, setExpired] = useState(() => valid && targetMs <= Date.now());

  useEffect(() => {
    if (!valid) {
      setExpired(false);
      return;
    }
    const remaining = targetMs - Date.now();
    if (remaining <= 0) {
      setExpired(true);
      return;
    }
    setExpired(false);
    const delay = Math.min(remaining, MAX_TIMEOUT_MS);
    const timer = window.setTimeout(() => {
      if (Date.now() >= targetMs) setExpired(true);
    }, delay);
    return () => window.clearTimeout(timer);
  }, [targetMs, valid]);

  return valid ? expired || targetMs <= Date.now() : false;
}

export function LiveExpiry({
  expiresAt,
  active,
  expired,
}: {
  expiresAt?: string;
  active: ReactNode;
  expired: ReactNode;
}) {
  const isExpired = useIsExpired(expiresAt, true);
  return <>{isExpired ? expired : active}</>;
}

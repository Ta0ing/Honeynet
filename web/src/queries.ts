import { queryOptions } from '@tanstack/react-query';
import { api } from './api';
import type { AttackEpisode, AttackerDossier } from './evolution';

export type PendingAlert = {
  id: string;
  event_id?: string;
  title: string;
  level: string;
  source_ip: string;
  created_at: string;
};

export type QueryPage<T> = { items: T[]; total: number };

export const activeEpisodesCountQuery = queryOptions<QueryPage<AttackEpisode>>({
  queryKey: ['episodes', 'active-count'],
  queryFn: ({ signal }) => api.get('/episodes', { params: { status: 'active', page: 1, page_size: 1 }, signal }),
  refetchInterval: 30_000,
  retry: false,
});

export const recentEpisodesQuery = queryOptions<QueryPage<AttackEpisode>>({
  queryKey: ['episodes', 'recent-50'],
  queryFn: ({ signal }) => api.get('/episodes', { params: { page: 1, page_size: 50 }, signal }),
  refetchInterval: 30_000,
  retry: false,
});

export const confirmedDossiersQuery = queryOptions<QueryPage<AttackerDossier>>({
  queryKey: ['dossiers', 'confirmed-50'],
  queryFn: ({ signal }) => api.get('/dossiers', { params: { status: 'confirmed', page: 1, page_size: 50 }, signal }),
  refetchInterval: 30_000,
  retry: false,
});

export const newAlertsQuery = queryOptions<QueryPage<PendingAlert>>({
  queryKey: ['alerts', 'new-20'],
  queryFn: ({ signal }) => api.get('/alerts', { params: { status: 'new', page: 1, page_size: 20 }, signal }),
  refetchInterval: 30_000,
});

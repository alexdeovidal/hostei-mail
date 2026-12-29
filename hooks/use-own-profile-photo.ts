'use client';
import { useCallback, useEffect, useMemo, useSyncExternalStore } from 'react';
import { useAuthStore } from '@/stores/auth-store';
import { readProfilePhoto, supportsProfilePhoto, writeProfilePhoto, type ProfilePhotoClient } from '@/lib/hmail-profile-photo';

type Snapshot = { status: 'idle' | 'loading' | 'ready' | 'error' | 'unavailable'; photo: string | null };
const unavailable: Snapshot = { status: 'unavailable', photo: null };
const idle: Snapshot = { status: 'idle', photo: null };

class PictureEntry {
  snapshot: Snapshot = idle;
  listeners = new Set<() => void>();
  constructor(readonly client: ProfilePhotoClient, readonly accountId: string) {}
  get = () => this.snapshot;
  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => { this.listeners.delete(fn); };
  };
  update(snapshot: Snapshot) {
    this.snapshot = snapshot;
    this.listeners.forEach(fn => fn());
  }
  load = async () => {
    if (this.snapshot.status === 'loading') return;
    this.update({ status: 'loading', photo: this.snapshot.photo });
    try {
      this.update({ status: 'ready', photo: await readProfilePhoto(this.client, this.accountId) });
    } catch {
      this.update({ status: 'error', photo: null });
    }
  };
}
/** No browser storage; exact authenticated JMAP client and local account login
 * scope, plus primary account ID. Nothing is looked up by an email address. */
const entries = new WeakMap<ProfilePhotoClient, Map<string, PictureEntry>>();
function entryFor(client: ProfilePhotoClient, localId: string, accountId: string) {
  let byId = entries.get(client);
  if (!byId) entries.set(client, byId = new Map());
  const key = JSON.stringify([localId, accountId]);
  let entry = byId.get(key);
  if (!entry) byId.set(key, entry = new PictureEntry(client, accountId));
  return entry;
}
const noSubscribe = () => () => {};
const noSnapshot = () => unavailable;

export function useOwnProfilePhoto(localAccountId: string | null | undefined, disabled = false) {
  const client = useAuthStore(s => !disabled && s.isAuthenticated && !s.isDemoMode &&
    localAccountId && s.activeAccountId === localAccountId ? s.client : null);
  const entry = useMemo(() => {
    if (!client || !localAccountId || !supportsProfilePhoto(client)) return null;
    return entryFor(client, localAccountId, client.getAccountId());
  }, [client, localAccountId]);
  const snapshot = useSyncExternalStore(entry?.subscribe ?? noSubscribe, entry?.get ?? noSnapshot, noSnapshot);
  useEffect(() => { if (entry?.snapshot.status === 'idle') void entry.load(); }, [entry]);
  const save = useCallback(async (photo: string | null) => {
    const state = useAuthStore.getState();
    if (!entry || !client || entry.snapshot.status !== 'ready' || !state.isAuthenticated || state.isDemoMode ||
        state.activeAccountId !== localAccountId || state.client !== client ||
        client.getAccountId() !== entry.accountId) throw new Error('profile-photo-unavailable');
    await writeProfilePhoto(client, entry.accountId, photo);
    entry.update({ status: 'ready', photo });
  }, [entry, client, localAccountId]);
  const retry = useCallback(() => { if (entry) void entry.load(); }, [entry]);
  return { ...snapshot, save, retry };
}

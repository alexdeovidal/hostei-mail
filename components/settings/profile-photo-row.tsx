'use client';
import { useRef, useState } from 'react';
import { useTranslations } from 'next-intl';
import { SettingItem } from './settings-section';
import { Button } from '@/components/ui/button';
import { Avatar } from '@/components/ui/avatar';
import { normalizeProfileFile } from '@/lib/hmail-profile-photo';
import { useOwnProfilePhoto } from '@/hooks/use-own-profile-photo';

export function ProfilePhotoRow({ accountId, name, email }: { accountId: string | null; name?: string; email?: string }) {
  const t = useTranslations('settings.account.profile_photo');
  const { status, photo, save, retry } = useOwnProfilePhoto(accountId);
  const picker = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const ready = status === 'ready' && !busy;
  async function change(file: File | null) {
    if (!ready) return;
    setBusy(true);
    setError(false);
    try { await save(file ? await normalizeProfileFile(file) : null); }
    catch { setError(true); }
    finally { setBusy(false); }
  }
  return (
    <SettingItem label={t('title')} description={t('description')}>
      <div className="flex flex-wrap items-center justify-start gap-2">
        <Avatar name={name} email={email} profileAccountId={accountId ?? undefined} disableFavicon size="lg" />
        <input ref={picker} type="file" accept="image/jpeg,image/png,image/webp" className="hidden" aria-label={t('upload')}
          onChange={(e) => { const file = e.target.files?.[0]; e.target.value = ''; if (file) void change(file); }} />
        <Button size="sm" variant="outline" disabled={!ready} onClick={() => picker.current?.click()}>{t('upload')}</Button>
        {photo && <Button size="sm" variant="ghost" disabled={!ready} onClick={() => void change(null)}>{t('remove')}</Button>}
        {status === 'error' && <Button size="sm" variant="ghost" onClick={retry}>{t('retry')}</Button>}
        {status === 'unavailable' && <span role="status" className="text-xs text-muted-foreground">{t('unavailable')}</span>}
        {(status === 'loading' || busy) && <span role="status" className="text-xs text-muted-foreground">{t('working')}</span>}
        {error && <span role="alert" className="text-xs text-destructive">{t('error')}</span>}
      </div>
    </SettingItem>
  );
}

'use client';
import { useRef, useState } from 'react';
import { useLocale } from 'next-intl';
import { HBOX_AI_BRANDING, HBOX_AI_BRAND } from '@/lib/hboxai-brand';
import { SettingItem } from './settings-section';
import { Button } from '@/components/ui/button';
import { Avatar } from '@/components/ui/avatar';
import { normalizeProfileFile } from '@/lib/hmail-profile-photo';
import { useOwnProfilePhoto } from '@/hooks/use-own-profile-photo';

const COPY = {
  en: { title: 'Profile photo', description: 'Private to your account in Hmail. Other mail providers decide which sender pictures they show.', upload: 'Choose photo', remove: 'Remove', retry: 'Try again', unavailable: 'Not available for this account.', working: 'Working…', error: 'Could not save the photo. Choose a JPEG, PNG or WebP, up to 5 MB, or try again.' },
  pt: { title: 'Foto de perfil', description: 'Privada na sua conta Hmail. Outros provedores decidem quais fotos de remetente exibem.', upload: 'Escolher foto', remove: 'Remover', retry: 'Tentar novamente', unavailable: 'Indisponível nesta conta.', working: 'Processando…', error: 'Não foi possível salvar a foto. Escolha JPEG, PNG ou WebP de até 5 MB ou tente novamente.' },
};

export function ProfilePhotoRow({ accountId, name, email }: { accountId: string | null; name?: string; email?: string }) {
  const copy = COPY[useLocale().toLowerCase().startsWith('pt') ? 'pt' : 'en'];
  const t = (key: keyof typeof COPY.en) => copy[key];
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
    <SettingItem label={t('title')} description={HBOX_AI_BRANDING ? t('description').replace('Hmail', HBOX_AI_BRAND.name) : t('description')}>
      <div data-testid="hmail-profile-photo" className="flex flex-wrap items-center justify-start gap-2">
        <Avatar name={name} email={email} profileAccountId={accountId ?? undefined} disableFavicon size="lg" />
        <input data-testid="hmail-profile-input" ref={picker} type="file" accept="image/jpeg,image/png,image/webp" className="hidden" aria-label={t('upload')}
          onChange={(e) => { const file = e.target.files?.[0]; e.target.value = ''; if (file) void change(file); }} />
        <Button data-testid="hmail-profile-upload" size="sm" variant="outline" disabled={!ready} onClick={() => picker.current?.click()}>{t('upload')}</Button>
        {photo && <Button data-testid="hmail-profile-remove" size="sm" variant="ghost" disabled={!ready} onClick={() => void change(null)}>{t('remove')}</Button>}
        {status === 'error' && <Button size="sm" variant="ghost" onClick={retry}>{t('retry')}</Button>}
        {status === 'unavailable' && <span role="status" className="text-xs text-muted-foreground">{t('unavailable')}</span>}
        {(status === 'loading' || busy) && <span role="status" className="text-xs text-muted-foreground">{t('working')}</span>}
        {error && <span role="alert" className="text-xs text-destructive">{t('error')}</span>}
      </div>
    </SettingItem>
  );
}

'use client';

import { useState } from 'react';
import { useLocale } from 'next-intl';
import { HBOX_AI_BRANDING, hboxAiTagline } from '@/lib/hboxai-brand';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Zap } from '@/components/icons';
import { cn } from '@/lib/cn';

const COPY = {
  pt: { label: 'Recursos de IA (em preparação)', status: 'IA desativada', text: 'Os recursos de inteligência artificial estão em preparação. Esta tela não lê, envia nem analisa seus e-mails.', items: ['Resumos de conversas mediante escolha do usuário', 'Triagem e organização sugeridas', 'Rascunhos de resposta com revisão humana'], policy: 'A ativação futura dependerá de autorização da organização, consentimento e controles de segurança. Nenhuma mensagem é usada para treinamento.', close: 'Fechar' },
  en: { label: 'AI features (in development)', status: 'AI disabled', text: 'Artificial intelligence features are in development. This screen does not read, send or analyze your email.', items: ['Conversation summaries when requested', 'Suggested triage and organization', 'Reply drafts with human review'], policy: 'Future activation requires organization authorization, consent and security controls. No message is used for training.', close: 'Close' },
};

export function HBoxAiRoadmapButton({ labelled = false, compact = false }: { labelled?: boolean; compact?: boolean }) {
  const locale = useLocale();
  const [open, setOpen] = useState(false);
  const copy = COPY[locale.toLowerCase().startsWith('pt') ? 'pt' : 'en'];
  if (!HBOX_AI_BRANDING) return null;
  return <>
    <Button type="button" variant="ghost" size={labelled ? 'sm' : 'icon'}
      className={cn('text-primary rounded-full shrink-0', compact && 'w-9 h-9')}
      aria-label={copy.label} title={copy.label}
      data-testid="hboxai-roadmap-trigger" onClick={() => setOpen(true)}>
      <Zap className="w-5 h-5" aria-hidden="true" />
      {labelled && <span>{copy.label}</span>}
    </Button>
    <Dialog isOpen={open} onClose={() => setOpen(false)} title="HBox AI"
      description={hboxAiTagline(locale)} testId="hboxai-roadmap"
      footer={<Button variant="outline" onClick={() => setOpen(false)}>{copy.close}</Button>}>
      <div className="space-y-4 text-sm">
        <span className="inline-flex rounded-full bg-muted px-3 py-1 font-semibold text-foreground">{copy.status}</span>
        <p>{copy.text}</p>
        <ul className="list-disc ps-5 space-y-2">
          {copy.items.map(item => <li key={item}>{item}</li>)}
        </ul>
        <p className="text-muted-foreground">{copy.policy}</p>
      </div>
    </Dialog>
  </>;
}

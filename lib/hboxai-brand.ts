/**
 * Product identity, enabled only by the new build-time brand switch.
 * Existing storage keys, sessions, URLs and JMAP identities remain unchanged.
 */
export const HBOX_AI_BRANDING = process.env.NEXT_PUBLIC_HBOXAI_BRANDING === '1';
const root = '/branding/hboxai';
export const HBOX_AI_BRAND = Object.freeze({
  name: 'HBox AI',
  light: root + '/SVG/HBoxAI-Logo.svg',
  dark: root + '/SVG/HBoxAI-Logo-Escuro.svg',
  mark: root + '/SVG/HBoxAI-Icone.svg',
  favicon: root + '/Web/favicon.svg',
  icon192: root + '/Web/icon-192.png',
  icon512: root + '/Web/icon-512.png',
  maskable512: root + '/Web/icon-maskable-512.png',
  apple: root + '/Web/apple-touch-icon.png',
  theme: '#081734',
  source: 'https://github.com/alexdeovidal/hostei-mail/tree/hboxai-webmail-brand',
});
export function hboxAiTagline(locale: string) {
  return locale.toLowerCase().startsWith('pt') ? 'A caixa de entrada inteligente.' : 'The intelligent inbox.';
}

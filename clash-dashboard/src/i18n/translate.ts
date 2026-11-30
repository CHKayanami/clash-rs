import { en, type TranslationKey } from './en';
import { zh } from './zh';

export type Locale = 'en' | 'zh';
export type { TranslationKey };
export type TranslationParams = Record<string, string | number>;
export type TranslateFn = (key: TranslationKey, params?: TranslationParams) => string;

export const LOCALE_STORAGE_KEY = 'clash-rs-locale';

const DICTIONARIES: Record<Locale, Record<TranslationKey, string>> = {
  en,
  zh,
};

function isLocale(value: string | null): value is Locale {
  return value === 'en' || value === 'zh';
}

export function resolveSupportedLocale(lang: unknown): Locale | null {
  if (typeof lang !== 'string') return null;
  const normalized = lang.trim().toLowerCase();
  if (normalized === 'zh' || normalized.startsWith('zh-') || normalized.startsWith('zh_')) {
    return 'zh';
  }
  if (normalized === 'en' || normalized.startsWith('en-') || normalized.startsWith('en_')) {
    return 'en';
  }
  return null;
}

export function detectInitialLocale(): Locale {
  if (typeof window === 'undefined') return 'en';

  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (isLocale(stored)) {
      return stored;
    }
  } catch {
    // Ignore storage access errors
  }

  const candidates = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const lang of candidates) {
    const matched = resolveSupportedLocale(lang);
    if (matched) {
      return matched;
    }
  }

  return 'en';
}

export function persistLocale(locale: Locale): void {
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage access errors
  }
}

export function getDateLocale(locale: Locale): string {
  return locale === 'zh' ? 'zh-CN' : 'en-US';
}

export function translate(
  locale: Locale,
  key: TranslationKey,
  params?: TranslationParams,
): string {
  const template = DICTIONARIES[locale][key] ?? en[key];
  if (!params) return template;

  return template.replace(/\{(\w+)\}/g, (_, name: string) => {
    const value = params[name];
    return value === undefined ? `{${name}}` : String(value);
  });
}

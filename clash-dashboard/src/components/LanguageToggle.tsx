import { useI18n } from '../hooks/useI18n';
import type { Locale } from '../i18n/translate';

const OPTIONS: { value: Locale; shortLabel: string; ariaLabelKey: 'language.zh' | 'language.en' }[] = [
  { value: 'zh', shortLabel: '中', ariaLabelKey: 'language.zh' },
  { value: 'en', shortLabel: 'EN', ariaLabelKey: 'language.en' },
];

export function LanguageToggle() {
  const { locale, setLocale, t } = useI18n();

  return (
    <div
      role="group"
      aria-label={t('language.label')}
      className="flex items-center rounded-full p-0.5 flex-shrink-0"
      style={{ background: 'var(--color-fill-medium)' }}
      title={t('language.switch')}
    >
      {OPTIONS.map(({ value, shortLabel, ariaLabelKey }) => {
        const active = locale === value;
        const label = t(ariaLabelKey);
        return (
          <button
            key={value}
            type="button"
            onClick={() => setLocale(value)}
            title={label}
            aria-label={label}
            aria-pressed={active}
            className="px-2 h-6 rounded-full flex items-center justify-center text-[11px] font-medium cursor-pointer transition-all"
            style={{
              background: active ? 'var(--color-input-focus-bg)' : 'transparent',
              color: active ? 'var(--color-text-primary)' : 'var(--color-text-secondary)',
              boxShadow: active ? '0 1px 3px rgba(0,0,0,0.12)' : 'none',
            }}
          >
            {shortLabel}
          </button>
        );
      })}
    </div>
  );
}

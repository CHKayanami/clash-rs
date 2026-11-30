import { Monitor, Sun, Moon } from 'lucide-react';
import { useTheme, type Theme } from '../hooks/useTheme';
import { useI18n } from '../hooks/useI18n';
import type { TranslationKey } from '../i18n/translate';

const OPTIONS: { value: Theme; icon: React.ReactNode; labelKey: TranslationKey }[] = [
  { value: 'system', icon: <Monitor size={13} />, labelKey: 'theme.system' },
  { value: 'light',  icon: <Sun size={13} />,     labelKey: 'theme.light'  },
  { value: 'dark',   icon: <Moon size={13} />,    labelKey: 'theme.dark'   },
];

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  const { t } = useI18n();

  return (
    <div
      role="group"
      aria-label={t('theme.label')}
      className="flex items-center rounded-full p-0.5 flex-shrink-0"
      style={{ background: 'var(--color-fill-medium)' }}
      title={t('theme.toggle')}
    >
      {OPTIONS.map(({ value, icon, labelKey }) => {
        const active = theme === value;
        const label = t(labelKey);
        return (
          <button
            key={value}
            onClick={() => setTheme(value)}
            title={label}
            aria-label={label}
            aria-pressed={active}
            className="w-7 h-6 rounded-full flex items-center justify-center transition-all"
            style={{
              background: active ? 'var(--color-input-focus-bg)' : 'transparent',
              color: active ? 'var(--color-text-primary)' : 'var(--color-text-secondary)',
              boxShadow: active ? '0 1px 3px rgba(0,0,0,0.12)' : 'none',
            }}
          >
            {icon}
          </button>
        );
      })}
    </div>
  );
}

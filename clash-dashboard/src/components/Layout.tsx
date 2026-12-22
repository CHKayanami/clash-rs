import { NavLink, Outlet } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { getEbpfStatus, getEcmpStatus, getVersion } from '../lib/api';
import {
  LayoutDashboard, Activity, Filter, Terminal,
  Server, SlidersHorizontal, GitBranch, Shield, Cpu, Zap,
  type LucideIcon,
} from 'lucide-react';
import logoUrl from '../assets/logo.png';
import { ThemeToggle } from './ThemeToggle';
import { LanguageToggle } from './LanguageToggle';
import { useI18n } from '../hooks/useI18n';
import type { TranslationKey } from '../i18n/translate';

interface NavItem {
  to: string;
  labelKey: TranslationKey;
  icon: LucideIcon;
  end?: boolean;
}

const baseNavItems: NavItem[] = [
  { to: '/', labelKey: 'nav.overview', icon: LayoutDashboard, end: true },
  { to: '/flows', labelKey: 'nav.flows', icon: GitBranch },
  { to: '/connections', labelKey: 'nav.connections', icon: Activity },
  { to: '/proxies', labelKey: 'nav.proxies', icon: Shield },
  { to: '/rules', labelKey: 'nav.rules', icon: Filter },
  { to: '/dns', labelKey: 'nav.dns', icon: Server },
  { to: '/logs', labelKey: 'nav.logs', icon: Terminal },
  { to: '/settings', labelKey: 'nav.settings', icon: SlidersHorizontal },
];

const ebpfNavItem: NavItem = { to: '/ebpf', labelKey: 'nav.ebpf', icon: Cpu };
const ecmpNavItem: NavItem = { to: '/ecmp', labelKey: 'nav.ecmp', icon: Zap };

export function Layout() {
  const { t } = useI18n();
  const { data: version, error } = useQuery({
    queryKey: ['version'],
    queryFn: getVersion,
    refetchInterval: 10000,
    retry: 0,
  });
  const { data: ebpfStatus } = useQuery({
    queryKey: ['ebpf-status'],
    queryFn: getEbpfStatus,
    staleTime: 30000,
    retry: 0,
  });
  const { data: ecmpStatus } = useQuery({
    queryKey: ['ecmp-status'],
    queryFn: getEcmpStatus,
    staleTime: 30000,
    retry: 0,
  });
  const isConnected = !!version && !error;
  const extraNavItems: NavItem[] = [];
  if (ecmpStatus?.enabled) extraNavItems.push(ecmpNavItem);
  if (ebpfStatus?.enabled) extraNavItems.push(ebpfNavItem);
  const navItems = extraNavItems.length > 0
    ? [...baseNavItems.slice(0, 6), ...extraNavItems, ...baseNavItems.slice(6)]
    : baseNavItems;

  return (
    <div className="flex flex-col h-screen overflow-hidden">
      {/* Top nav bar — Apple liquid glass */}
      <header className="liquid-glass flex-shrink-0 sticky top-0 z-50" style={{ height: 52 }}>
        {/* Inner content constrained to same max-width as pages */}
        <div className="h-full max-w-7xl mx-auto px-4 flex items-center gap-3">
          {/* Logo — real clash-rs icon from public/favicon.svg */}
          <div className="flex items-center gap-2 flex-shrink-0">
            <img src={logoUrl} alt="clash-rs" className="w-7 h-7 rounded-lg" />
            <span className="font-semibold text-[15px] hidden sm:inline" style={{ color: 'var(--color-text-primary)' }}>
              clash-rs
            </span>
          </div>

          {/* Nav */}
          <nav className="flex items-center gap-0.5 flex-1 overflow-x-auto">
            {navItems.map(({ to, labelKey, icon: Icon, end }) => {
              const label = t(labelKey);
              return (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  aria-label={label}
                  title={label}
                  className={({ isActive }) =>
                    `flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[13px] font-medium whitespace-nowrap transition-all flex-shrink-0 ${
                      isActive
                        ? 'nav-pill-glass text-[#0071e3]'
                        : 'nav-inactive'
                    }`
                  }
                >
                  <Icon size={14} />
                  <span className="hidden sm:inline">{label}</span>
                </NavLink>
              );
            })}
          </nav>

          <LanguageToggle />

          <ThemeToggle />

          {/* Connection status */}
          <div className="flex items-center gap-2 flex-shrink-0">
            <div className="relative w-2 h-2 flex-shrink-0">
              <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-[#34c759]' : 'bg-[#ff3b30]'}`} />
              {isConnected && (
                <div
                  className="absolute inset-0 w-2 h-2 rounded-full bg-[#34c759] animate-ping"
                  style={{ opacity: 0.6 }}
                />
              )}
            </div>
            <span className="text-[13px] font-medium hidden sm:inline" style={{ color: 'var(--color-text-secondary)' }}>
              {isConnected ? `v${version?.version}` : t('nav.offline')}
            </span>
          </div>
        </div>
      </header>

      {/* Page content — centred, max-width capped */}
      <main className="flex-1 overflow-auto has-[:modal]:overflow-hidden">
        <div className="max-w-7xl mx-auto">
          <Outlet />
        </div>
      </main>
    </div>
  );
}

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  AlertCircle,
  ChevronDown,
  ChevronUp,
  Gauge,
  Network,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  getEcmpStatus,
  setEcmpTargetEnabled,
  triggerEcmpRetest,
  type EcmpPortEntry,
  type EcmpSampleReport,
  type EcmpTarget,
} from '../lib/api';
import { formatEndpoint, isIpLiteral } from '../lib/utils';
import { useI18n } from '../hooks/useI18n';
import type { TranslateFn } from '../i18n/translate';

interface BadgeStyle {
  label: string;
  background: string;
  color: string;
}

function getTargetStateBadge(state: EcmpTarget['state'], t: TranslateFn): BadgeStyle {
  switch (state) {
    case 'active':
      return {
        label: t('ecmp.state.active'),
        background: 'rgba(52,199,89,0.12)',
        color: '#34c759',
      };
    case 'warming':
      return {
        label: t('ecmp.state.warming'),
        background: 'rgba(0,113,227,0.12)',
        color: '#0071e3',
      };
    case 'cooling':
      return {
        label: t('ecmp.state.cooling'),
        background: 'rgba(255,149,0,0.12)',
        color: '#ff9500',
      };
    case 'observe':
      return {
        label: t('ecmp.state.observe'),
        background: 'rgba(175,82,222,0.12)',
        color: '#af52de',
      };
    case 'paused':
      return {
        label: t('ecmp.state.paused'),
        background: 'rgba(255,59,48,0.12)',
        color: '#ff3b30',
      };
    case 'disabled':
      return {
        label: t('ecmp.state.disabled'),
        background: 'var(--color-fill-medium)',
        color: 'var(--color-text-secondary)',
      };
  }
}

function getPortStatusBadge(status: EcmpPortEntry['status'], t: TranslateFn): BadgeStyle {
  switch (status) {
    case 'ready':
      return {
        label: t('ecmp.portStatus.ready'),
        background: 'rgba(52,199,89,0.12)',
        color: '#34c759',
      };
    case 'cooling':
      return {
        label: t('ecmp.portStatus.cooling'),
        background: 'rgba(255,149,0,0.12)',
        color: '#ff9500',
      };
    case 'in_use':
      return {
        label: t('ecmp.portStatus.in_use'),
        background: 'rgba(0,113,227,0.12)',
        color: '#0071e3',
      };
    case 'busy':
      return {
        label: t('ecmp.portStatus.busy'),
        background: 'rgba(142,142,147,0.12)',
        color: 'var(--color-text-secondary)',
      };
    case 'probing':
      return {
        label: t('ecmp.portStatus.probing'),
        background: 'rgba(175,82,222,0.12)',
        color: '#af52de',
      };
  }
}

function formatMs(val?: number | null): string {
  if (val === undefined || val === null || Number.isNaN(val)) return '—';
  return `${val.toFixed(1)} ms`;
}

// The API reports time saved. Display the change in RTT relative to exploration.
function formatGain(val?: number | null): { text: string; color: string } {
  if (val === undefined || val === null || Number.isNaN(val)) {
    return { text: '—', color: 'var(--color-text-secondary)' };
  }
  if (val > 0.05) {
    return { text: `-${val.toFixed(1)} ms`, color: '#34c759' };
  }
  if (val < -0.05) {
    return { text: `+${Math.abs(val).toFixed(1)} ms`, color: '#ff9500' };
  }
  return { text: '0.0 ms', color: 'var(--color-text-secondary)' };
}

function formatTimestamp(ts: number, locale: string): string {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleTimeString(locale, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function TargetCard({
  target,
  onRetest,
  retesting,
  onToggle,
  toggling,
}: {
  target: EcmpTarget;
  onRetest: (id: string) => void;
  retesting: boolean;
  onToggle: (id: string, enabled: boolean) => void;
  toggling: boolean;
}) {
  const { t, dateLocale } = useI18n();
  const [showPorts, setShowPorts] = useState(false);

  const stateBadge = getTargetStateBadge(target.state, t);
  const estimated = target.gain_ms == null && target.estimated_gain_ms != null;
  const gain = formatGain(target.gain_ms ?? target.estimated_gain_ms);
  const p95Gain = formatGain(target.p95_gain_ms);
  const endpoint = formatEndpoint(target.server, target.port);
  const fallbackTotal =
    target.fallback_empty +
    target.fallback_inactive +
    target.fallback_bind_error +
    target.fallback_connect_error;

  const outcomes = target.issued + fallbackTotal + target.preferred_failed;
  const statRows: Array<{ key: string; label: string; report: EcmpSampleReport }> = [
    { key: 'business', label: t('ecmp.cat.business'), report: target.stats.business },
    { key: 'explore', label: t('ecmp.cat.explore'), report: target.stats.explore },
    { key: 'recheck', label: t('ecmp.cat.recheck'), report: target.stats.recheck },
    { key: 'ordinary', label: t('ecmp.cat.ordinary'), report: target.stats.ordinary },
  ];

  return (
    <div
      className="rounded-2xl border p-4 space-y-4"
      style={{ background: 'var(--color-card-bg)', borderColor: 'var(--color-separator)' }}
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2
              className="text-[15px] font-semibold truncate"
              style={{ color: 'var(--color-text-primary)' }}
            >
              {target.name}
            </h2>
            {target.provider && (
              <span
                className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium"
                style={{
                  background: 'var(--color-fill-medium)',
                  color: 'var(--color-text-secondary)',
                }}
              >
                {target.provider}
              </span>
            )}
            {target.selected && (
              <span
                className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium"
                style={{ background: 'rgba(0,113,227,0.14)', color: '#0071e3' }}
              >
                {t('ecmp.selectedBadge')}
              </span>
            )}
            <span
              className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium"
              style={{ background: stateBadge.background, color: stateBadge.color }}
            >
              {stateBadge.label}
            </span>
            <span
              className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium"
              style={{
                background: 'var(--color-fill-medium)',
                color: 'var(--color-text-secondary)',
              }}
            >
              {t(`ecmp.mode.${target.mode}`)} · {t(`ecmp.method.${target.method}`)}
            </span>
            {target.pause_reason && (
              <span
                className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-mono"
                style={{ background: 'rgba(255,59,48,0.12)', color: '#ff3b30' }}
              >
                {target.pause_reason}
              </span>
            )}
          </div>
          <div
            className="text-[12px] font-mono flex flex-wrap items-center gap-x-3 gap-y-0.5"
            style={{ color: 'var(--color-text-secondary)' }}
          >
            <span>
              {target.transport === 'quic' ? 'QUIC' : 'TCP'} {endpoint}
              {!isIpLiteral(target.server) &&
              target.resolved_addr &&
              target.resolved_addr !== endpoint
                ? ` → ${target.resolved_addr}`
                : ''}
            </span>
            {target.local_ip && (
              <span>
                src: {target.local_ip}
                {target.iface ? ` (${target.iface})` : ''}
              </span>
            )}
            <span>
              {t('ecmp.metric.portRange')}: {target.port_range}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onRetest(target.id)}
            disabled={!target.enabled || retesting || toggling}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-medium border transition-opacity disabled:opacity-40"
            style={{
              background: 'var(--color-fill-light)',
              borderColor: 'var(--color-separator)',
              color: 'var(--color-text-primary)',
            }}
          >
            <RotateCw size={12} className={retesting ? 'animate-spin' : ''} />
            <span>{retesting ? t('ecmp.retesting') : t('ecmp.retest')}</span>
          </button>

          <button
            type="button"
            role="switch"
            aria-checked={target.enabled}
            aria-label={t('ecmp.toggleAria', { name: target.name })}
            disabled={toggling}
            onClick={() => onToggle(target.id, !target.enabled)}
            className="w-10 h-6 rounded-full transition-colors flex-shrink-0 relative disabled:opacity-50"
            style={{ background: target.enabled ? '#34c759' : 'var(--color-toggle-off)' }}
          >
            <span
              className="absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-all"
              style={{ left: target.enabled ? '50%' : '2px' }}
            />
          </button>
        </div>
      </div>

      {/* Key Metrics */}
      <div
        className={`grid grid-cols-2 lg:grid-cols-4 gap-2.5 transition-opacity ${
          target.enabled ? '' : 'opacity-60'
        }`}
      >
        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.stock')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: 'var(--color-text-primary)' }}>
            {target.available} / {target.stock_target}
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.coolingInUse')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: 'var(--color-text-primary)' }}>
            {target.cooling} / {target.in_use}
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.boundary')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: 'var(--color-text-primary)' }}>
            {target.boundary_ms > 0 ? formatMs(target.boundary_ms) : '—'}
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.gain')}
            {estimated && (
              <span
                className="ml-1.5 inline-block rounded px-1.5 py-0.5 text-[10px] font-medium"
                style={{ background: 'var(--color-fill-medium)', color: 'var(--color-text-primary)' }}
              >
                {t('ecmp.estimated')}
              </span>
            )}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: gain.color }}>
            {gain.text}
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.p95Gain')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: p95Gain.color }}>
            {p95Gain.text}
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.hitRate')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: 'var(--color-text-primary)' }}>
            {outcomes ? `${((target.issued / outcomes) * 100).toFixed(1)}%` : '—'}
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.metric.issuedFallback')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5 break-words" style={{ color: 'var(--color-text-primary)' }}>
            {target.issued} / {fallbackTotal} /{' '}
            <span style={{ color: target.preferred_failed > 0 ? '#ff3b30' : 'inherit' }}>
              {target.preferred_failed}
            </span>
          </div>
        </div>

        <div
          className="rounded-xl p-2.5 border"
          style={{ background: 'var(--color-fill-light)', borderColor: 'var(--color-separator)' }}
        >
          <div className="text-[11px]" style={{ color: 'var(--color-text-secondary)' }}>
            {target.pending_probes > 0 ? t('ecmp.metric.pendingProbes') : t('ecmp.metric.retestKept')}
          </div>
          <div className="text-[15px] font-semibold font-mono mt-0.5" style={{ color: 'var(--color-text-primary)' }}>
            {target.pending_probes > 0
              ? target.pending_probes
              : `${target.kept} / ${target.checked}`}
          </div>
        </div>
      </div>

      {/* Latency Breakdown Table */}
      <div className={`overflow-x-auto transition-opacity ${target.enabled ? '' : 'opacity-60'}`}>
        <table className="w-full text-[12px]">
          <thead>
            <tr
              className="border-b text-left"
              style={{ borderColor: 'var(--color-separator)', color: 'var(--color-text-secondary)' }}
            >
              <th className="py-1.5 pr-3 font-medium">{t('ecmp.table.category')}</th>
              <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.table.valid')}</th>
              <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.table.mean')}</th>
              <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.table.median')}</th>
              <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.table.p95')}</th>
              <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.table.jitter')}</th>
              <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.table.retrans')}</th>
              <th className="py-1.5 pl-2 font-medium text-right">{t('ecmp.table.timeout')}</th>
            </tr>
          </thead>
          <tbody>
            {statRows.map(({ key, label, report }) => (
              <tr
                key={key}
                className="border-b last:border-b-0"
                style={{ borderColor: 'var(--color-separator)' }}
              >
                <td className="py-1.5 pr-3 font-medium" style={{ color: 'var(--color-text-primary)' }}>
                  {label}
                </td>
                <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-secondary)' }}>
                  {report.valid}
                </td>
                <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-primary)' }}>
                  {report.valid > 0 ? formatMs(report.mean_ms) : '—'}
                </td>
                <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-primary)' }}>
                  {report.valid > 0 ? formatMs(report.median_ms) : '—'}
                </td>
                <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-secondary)' }}>
                  {report.valid > 0 ? formatMs(report.p95_ms) : '—'}
                </td>
                <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-secondary)' }}>
                  {report.valid > 0 ? formatMs(report.jitter_ms) : '—'}
                </td>
                <td className="py-1.5 px-2 font-mono text-right" style={{ color: report.retransmit > 0 ? '#ff9500' : 'var(--color-text-secondary)' }}>
                  {report.retransmit}
                </td>
                <td className="py-1.5 pl-2 font-mono text-right" style={{ color: report.timeout > 0 ? '#ff3b30' : 'var(--color-text-secondary)' }}>
                  {report.timeout}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="text-[11px] leading-relaxed" style={{ color: 'var(--color-text-secondary)' }}>
        <p>{t(target.mode === 'observe' ? 'ecmp.observeHelp' : 'ecmp.gainHelp')}</p>
        {target.gain_ms == null && <p>{t('ecmp.estimateHelp')}</p>}
        {target.mode === 'live' && target.transport === 'quic' && target.p95_gain_ms == null && (
          <p>{t('ecmp.quicHelp')}</p>
        )}
        {target.stats.recent_tfo_fallback && target.stats.ordinary.valid === 0 && (
          <p>{t('ecmp.fallbackTfo')}</p>
        )}
      </div>

      {/* Expandable Preferred Ports List */}
      <div className="pt-1 border-t" style={{ borderColor: 'var(--color-separator)' }}>
        <button
          type="button"
          onClick={() => setShowPorts((v) => !v)}
          className="inline-flex items-center gap-1.5 text-[12px] font-medium"
          style={{ color: '#0071e3' }}
        >
          {showPorts ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          <span>
            {showPorts
              ? t('ecmp.ports.toggleHide', { count: target.top_ports.length })
              : t('ecmp.ports.toggleShow', { count: target.top_ports.length })}
          </span>
        </button>

        {showPorts && (
          <div className="mt-2.5">
            {target.top_ports.length === 0 ? (
              <div className="text-[12px] py-2" style={{ color: 'var(--color-text-secondary)' }}>
                {t('ecmp.ports.empty')}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-[12px]">
                  <thead>
                    <tr
                      className="border-b text-left"
                      style={{ borderColor: 'var(--color-separator)', color: 'var(--color-text-secondary)' }}
                    >
                      <th className="py-1.5 pr-3 font-medium">{t('ecmp.ports.port')}</th>
                      <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.ports.rtt')}</th>
                      <th className="py-1.5 px-2 font-medium">{t('ecmp.ports.status')}</th>
                      <th className="py-1.5 px-2 font-medium text-right">{t('ecmp.ports.cooldown')}</th>
                      <th className="py-1.5 pl-2 font-medium text-right">{t('ecmp.ports.measuredAt')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {target.top_ports.map((entry) => {
                      const badge = getPortStatusBadge(entry.status, t);
                      return (
                        <tr
                          key={entry.port}
                          className="border-b last:border-b-0"
                          style={{ borderColor: 'var(--color-separator)' }}
                        >
                          <td className="py-1.5 pr-3 font-mono font-medium" style={{ color: 'var(--color-text-primary)' }}>
                            {entry.port}
                          </td>
                          <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-primary)' }}>
                            {formatMs(entry.rtt_ms)}
                          </td>
                          <td className="py-1.5 px-2">
                            <span
                              className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium"
                              style={{ background: badge.background, color: badge.color }}
                            >
                              {badge.label}
                            </span>
                          </td>
                          <td className="py-1.5 px-2 font-mono text-right" style={{ color: 'var(--color-text-secondary)' }}>
                            {entry.cooldown_remaining_secs > 0 ? `${entry.cooldown_remaining_secs}s` : '—'}
                          </td>
                          <td className="py-1.5 pl-2 font-mono text-right" style={{ color: 'var(--color-text-secondary)' }}>
                            {formatTimestamp(entry.measured_at, dateLocale)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export function Ecmp() {
  const { t } = useI18n();
  const {
    data,
    isLoading,
    isFetching,
    error,
    refetch,
  } = useQuery({
    queryKey: ['ecmp-status'],
    queryFn: getEcmpStatus,
    refetchInterval: 4000,
    retry: 0,
  });

  const [manualRefreshing, setManualRefreshing] = useState(false);
  const [retestingMap, setRetestingMap] = useState<Record<string, boolean>>({});
  const [togglingMap, setTogglingMap] = useState<Record<string, boolean>>({});
  const [actionError, setActionError] = useState<string | null>(null);

  async function handleRefresh() {
    if (manualRefreshing || isFetching) return;
    setManualRefreshing(true);
    try {
      await Promise.all([
        refetch(),
        new Promise((resolve) => window.setTimeout(resolve, 350)),
      ]);
    } finally {
      setManualRefreshing(false);
    }
  }

  async function handleRetest(id: string) {
    if (retestingMap[id]) return;
    setActionError(null);
    setRetestingMap((prev) => ({ ...prev, [id]: true }));
    try {
      await triggerEcmpRetest(id);
      await refetch();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : t('ecmp.retestFailed'));
    } finally {
      window.setTimeout(() => {
        setRetestingMap((prev) => ({ ...prev, [id]: false }));
      }, 600);
    }
  }

  async function handleToggle(id: string, enabled: boolean) {
    if (togglingMap[id]) return;
    setActionError(null);
    setTogglingMap((prev) => ({ ...prev, [id]: true }));
    try {
      await setEcmpTargetEnabled(id, enabled);
      await refetch();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : t('ecmp.toggleFailed'));
    } finally {
      setTogglingMap((prev) => ({ ...prev, [id]: false }));
    }
  }

  const summary = data?.summary;
  const targets = [...(data?.targets ?? [])].sort(
    (a, b) => Number(b.selected) - Number(a.selected)
  );
  const avgP95Gain = formatGain(summary?.avg_p95_gain_ms);
  const avgGain = formatGain(summary?.avg_gain_ms);
  const hitRateText =
    summary?.hit_rate !== undefined && summary?.hit_rate !== null
      ? `${(summary.hit_rate * 100).toFixed(1)}%`
      : '—';

  return (
    <div className="p-4 sm:p-6 space-y-5">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1
            className="text-[22px] font-semibold tracking-tight flex items-center gap-2"
            style={{ color: 'var(--color-text-primary)' }}
          >
            <Zap size={20} className="text-[#0071e3]" />
            <span>{t('ecmp.title')}</span>
          </h1>
          <p className="text-[13px] mt-0.5" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.subtitle')}
          </p>
        </div>

        <button
          onClick={handleRefresh}
          disabled={manualRefreshing || isFetching}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-[13px] font-medium border transition-opacity disabled:opacity-50"
          style={{
            background: 'var(--color-card-bg)',
            borderColor: 'var(--color-separator)',
            color: 'var(--color-text-primary)',
          }}
        >
          <RefreshCw size={13} className={manualRefreshing || isFetching ? 'animate-spin' : ''} />
          <span>{manualRefreshing || isFetching ? t('common.refreshing') : t('common.refresh')}</span>
        </button>
      </div>

      {actionError && (
        <div
          className="rounded-xl border px-4 py-3 text-[13px] flex items-center gap-2"
          style={{
            background: 'rgba(255,59,48,0.08)',
            borderColor: 'rgba(255,59,48,0.25)',
            color: '#ff3b30',
          }}
        >
          <AlertCircle size={15} />
          <span>{actionError}</span>
        </div>
      )}

      {isLoading ? (
        <div
          className="rounded-2xl border p-8 text-center text-[13px]"
          style={{
            background: 'var(--color-card-bg)',
            borderColor: 'var(--color-separator)',
            color: 'var(--color-text-secondary)',
          }}
        >
          {t('ecmp.loading')}
        </div>
      ) : error ? (
        <div
          className="rounded-2xl border p-6 flex items-center gap-3 text-[13px]"
          style={{
            background: 'rgba(255,59,48,0.08)',
            borderColor: 'rgba(255,59,48,0.25)',
            color: '#ff3b30',
          }}
        >
          <AlertCircle size={16} />
          <span>{t('ecmp.loadError')}</span>
        </div>
      ) : !data?.enabled || targets.length === 0 ? (
        <div
          className="rounded-2xl border p-8 text-center space-y-2"
          style={{ background: 'var(--color-card-bg)', borderColor: 'var(--color-separator)' }}
        >
          <Zap size={24} className="mx-auto text-[#0071e3] opacity-75" />
          <div className="text-[15px] font-semibold" style={{ color: 'var(--color-text-primary)' }}>
            {t('ecmp.emptyTitle')}
          </div>
          <p className="text-[13px] max-w-lg mx-auto" style={{ color: 'var(--color-text-secondary)' }}>
            {t('ecmp.emptyDesc')}
          </p>
        </div>
      ) : (
        <>
          {/* Summary KPI Grid */}
          {summary && (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div
                  className="rounded-2xl border p-4"
                  style={{ background: 'var(--color-card-bg)', borderColor: 'var(--color-separator)' }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--color-text-secondary)' }}>
                      {t('ecmp.summary.targets')}
                    </span>
                    <Network size={15} className="text-[#0071e3]" />
                  </div>
                  <div className="text-[24px] font-semibold font-mono mt-1" style={{ color: 'var(--color-text-primary)' }}>
                    {summary.total_targets}
                  </div>
                  <div className="text-[11px] mt-1" style={{ color: 'var(--color-text-secondary)' }}>
                    {t('ecmp.summary.targetsSub', {
                      active: summary.active_targets,
                      warming: summary.warming_targets,
                      cooling: summary.cooling_targets,
                    })}
                    {summary.disabled_targets > 0
                      ? t('ecmp.summary.targetsDisabled', {
                          disabled: summary.disabled_targets,
                        })
                      : ''}
                  </div>
                </div>

                <div
                  className="rounded-2xl border p-4"
                  style={{ background: 'var(--color-card-bg)', borderColor: 'var(--color-separator)' }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--color-text-secondary)' }}>
                      {t('ecmp.summary.availablePorts')}
                    </span>
                    <Zap size={15} className="text-[#34c759]" />
                  </div>
                  <div className="text-[24px] font-semibold font-mono mt-1" style={{ color: 'var(--color-text-primary)' }}>
                    {summary.total_available}
                  </div>
                  <div className="text-[11px] mt-1" style={{ color: 'var(--color-text-secondary)' }}>
                    {t('ecmp.summary.portsSub', {
                      cooling: summary.total_cooling,
                      inUse: summary.total_in_use,
                    })}
                  </div>
                </div>

                <div
                  className="rounded-2xl border p-4"
                  style={{ background: 'var(--color-card-bg)', borderColor: 'var(--color-separator)' }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--color-text-secondary)' }}>
                      {t('ecmp.summary.hitRate')}
                    </span>
                    <ShieldCheck size={15} className="text-[#af52de]" />
                  </div>
                  <div className="text-[24px] font-semibold font-mono mt-1" style={{ color: 'var(--color-text-primary)' }}>
                    {hitRateText}
                  </div>
                  <div className="text-[11px] mt-1" style={{ color: 'var(--color-text-secondary)' }}>
                    {t('ecmp.summary.hitRateSub', {
                      issued: summary.total_issued,
                      fallback: summary.total_fallback,
                      failed: summary.total_preferred_failed,
                    })}
                  </div>
                </div>

                <div
                  className="rounded-2xl border p-4"
                  style={{ background: 'var(--color-card-bg)', borderColor: 'var(--color-separator)' }}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[12px] font-medium" style={{ color: 'var(--color-text-secondary)' }}>
                      {t('ecmp.summary.avgGain')}
                    </span>
                    <Gauge size={15} className="text-[#ff9500]" />
                  </div>
                  <div className="text-[24px] font-semibold font-mono mt-1" style={{ color: avgGain.color }}>
                    {avgGain.text}
                  </div>
                  <div className="text-[11px] mt-1" style={{ color: 'var(--color-text-secondary)' }}>
                    {t('ecmp.summary.avgP95Gain')}{' '}
                    <span className="font-mono" style={{ color: avgP95Gain.color }}>{avgP95Gain.text}</span>
                  </div>
                  <div className="text-[11px] mt-1" style={{ color: 'var(--color-text-secondary)' }}>
                    {t('ecmp.summary.probingSub', {
                      inflight: summary.global_inflight,
                      limit: summary.global_concurrency_limit,
                    })}
                  </div>
                </div>
              </div>

              {/* Scheduler Priority & Rate Summary Bar */}
              <div
                className="rounded-xl border px-4 py-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px]"
                style={{
                  background: 'var(--color-card-bg)',
                  borderColor: 'var(--color-separator)',
                  color: 'var(--color-text-secondary)',
                }}
              >
                <span
                  className="inline-flex items-center gap-1.5 font-medium"
                  style={{ color: summary.selected_targets > 0 ? '#0071e3' : 'var(--color-text-secondary)' }}
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full"
                    style={{ background: summary.selected_targets > 0 ? '#0071e3' : 'var(--color-text-secondary)' }}
                  />
                  {t('ecmp.summary.selectedTargets', { count: summary.selected_targets })}
                </span>
                <span className="opacity-40">·</span>
                <span className="font-mono">
                  {t('ecmp.summary.globalCap', {
                    rate: summary.global_rate_limit,
                    concurrency: summary.global_concurrency_limit,
                  })}
                </span>
                <span className="opacity-40">·</span>
                <span className="font-mono">
                  {t('ecmp.summary.selectedCap', {
                    rate: summary.selected_rate_limit,
                    concurrency: summary.selected_concurrency_limit,
                  })}
                </span>
                <span className="opacity-40">·</span>
                <span className="font-mono" style={{ color: 'var(--color-text-primary)' }}>
                  {t('ecmp.summary.recentRate', {
                    rate: summary.recent_probe_rate_10s.toFixed(1),
                  })}
                </span>
              </div>
            </>
          )}

          {/* Target Details List */}
          <div className="space-y-4">
            {targets.map((target) => (
              <TargetCard
                key={target.id}
                target={target}
                onRetest={handleRetest}
                retesting={!!retestingMap[target.id]}
                onToggle={handleToggle}
                toggling={!!togglingMap[target.id]}
              />
            ))}
          </div>
        </>
      )}
    </div>
  );
}

import { useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { closeAllConnections, closeConnection, getClosedConnections, getWsUrl } from '../lib/api';
import { useWebSocket } from '../hooks/useWebSocket';
import { useVirtualRows } from '../hooks/useVirtualRows';
import { X, Info, RefreshCw, Trash2, Search, ArrowUp, ArrowDown, Activity } from 'lucide-react';
import type { ConnectionsData, Connection } from '../lib/api';
import { ConnectionDetails } from './ConnectionDetails';
import { formatBytes, formatPort } from '../lib/utils';
import { getApiUrl } from '../lib/settings';
import { useI18n } from '../hooks/useI18n';

const ROW_HEIGHT = 52;
const OVERSCAN = 8;
const CLOSED_WINDOWS = [5, 10, 20, 30] as const;
const EMPTY_CONNECTIONS: Connection[] = [];

function formatDuration({ start, closedAt }: Connection, now = Date.now()): string {
  const end = closedAt ? Date.parse(closedAt) : now;
  const diff = Math.max(0, Math.floor((end - Date.parse(start)) / 1000));
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ${diff % 60}s`;
  return `${Math.floor(diff / 3600)}h ${Math.floor((diff % 3600) / 60)}m`;
}

function snapshot(connection: Connection, now = Date.now()) {
  return { connection, duration: formatDuration(connection, now), ended: false };
}

function IconBadge({ bg, children }: { bg: string; children: React.ReactNode }) {
  return (
    <div
      className="w-7 h-7 rounded-lg flex items-center justify-center flex-shrink-0"
      style={{ background: bg }}
    >
      {children}
    </div>
  );
}

export function Connections() {
  const { t } = useI18n();
  const [search, setSearch] = useState('');
  const wsUrl = getWsUrl('/ws/connections?interval=2');
  const [lastMessage, setLastMessage] = useState<ConnectionsData | null>(null);
  const [closed, setClosed] = useState(false);
  const [closedWindow, setClosedWindow] = useState<(typeof CLOSED_WINDOWS)[number]>(5);
  const [detail, setDetail] = useState<ReturnType<typeof snapshot> | null>(null);
  const readyState = useWebSocket<ConnectionsData>(wsUrl, message => {
    setLastMessage(message);
    if (closed) return;

    const now = Date.now();
    setDetail(current => {
      if (!current || current.ended) return current;
      const latest = message.connections.find(conn => conn.id === current.connection.id);
      return latest ? snapshot(latest, now) : { ...current, ended: true };
    });
  });
  const history = useQuery({
    queryKey: ['closedConnections', getApiUrl(), closedWindow],
    queryFn: ({ signal }) => getClosedConnections({ minutes: closedWindow, signal }),
    enabled: closed,
    staleTime: 0,
    refetchOnWindowFocus: false,
    retry: false,
    gcTime: 0,
  });

  const active = lastMessage?.connections ?? EMPTY_CONNECTIONS;
  const connections = closed ? (history.data ?? EMPTY_CONNECTIONS) : active;
  const downloadTotal = lastMessage?.downloadTotal ?? 0;
  const uploadTotal = lastMessage?.uploadTotal ?? 0;
  const query = search.trim().toLowerCase();
  const filtered = useMemo(() => {
    if (!query) return connections;
    return connections.filter(conn =>
      [conn.id, conn.rule, conn.rulePayload, conn.chains?.join(' '), ...Object.values(conn.metadata)]
        .some(value => String(value ?? '').toLowerCase().includes(query)),
    );
  }, [connections, query]);

  const error = closed ? history.isError : readyState === 'CLOSED';
  const errorMessage = error && (
    <p role="alert" className="text-sm text-red-500">
      {t(closed ? 'connections.failed' : 'connections.reconnecting')}
    </p>
  );
  const loading = closed ? history.isPending : !lastMessage;
  const emptyText = loading ? t('connections.loading') : query ? t('connections.noMatch')
    : closed ? t('connections.emptyClosed', { minutes: closedWindow }) : t('connections.empty');

  const {
    containerRef,
    onScroll,
    resetScroll,
    startIndex,
    endIndex,
    topSpacer,
    bottomSpacer,
  } = useVirtualRows({
    count: filtered.length,
    rowHeight: ROW_HEIGHT,
    overscan: OVERSCAN,
  });
  const visibleConnections = filtered.slice(startIndex, endIndex);
  const colCount = closed ? 8 : 9;

  const closeAllMutation = useMutation({ mutationFn: closeAllConnections });
  const closeOneMutation = useMutation({ mutationFn: closeConnection });

  return (
    <div className="p-6 space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--color-text-primary)' }}>{t('connections.title')}</h1>
        {!closed && <button
          onClick={() => closeAllMutation.mutate()}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-medium transition-colors"
          style={{ background: 'rgba(255,59,48,0.1)', color: '#ff3b30' }}
        >
          <Trash2 size={13} />
          {t('connections.closeAll')}
        </button>}
      </div>

      {/* Summary InsetGroup card */}
      <div
        className="text-[11px] font-semibold uppercase tracking-[0.06em] px-1"
        style={{ color: 'var(--color-text-secondary)' }}
      >
        {t('connections.summary')}
      </div>
      <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        {[
          {
            id: 'active',
            icon: <Activity size={14} className="text-white" />,
            bg: '#0071e3',
            label: t('connections.activeConnections'),
            value: lastMessage ? String(active.length) : '—',
          },
          {
            id: 'upload',
            icon: <ArrowUp size={14} className="text-white" />,
            bg: '#34c759',
            label: t('connections.totalUpload'),
            value: formatBytes(uploadTotal),
          },
          {
            id: 'download',
            icon: <ArrowDown size={14} className="text-white" />,
            bg: '#ff9500',
            label: t('connections.totalDownload'),
            value: formatBytes(downloadTotal),
          },
        ].map((row, idx, arr) => (
          <div
            key={row.id}
            className="flex items-center gap-3 px-4"
            style={{
              minHeight: 52,
              borderBottom: idx < arr.length - 1 ? '1px solid var(--color-separator)' : 'none',
            }}
          >
            <IconBadge bg={row.bg}>{row.icon}</IconBadge>
            <span className="text-[15px] flex-1" style={{ color: 'var(--color-text-primary)' }}>{row.label}</span>
            <span className="text-[15px] font-mono" style={{ color: 'var(--color-text-secondary)' }}>{row.value}</span>
          </div>
        ))}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <div className="flex rounded-xl p-1 bg-[var(--color-fill-medium)]">
          {(['active', 'closed'] as const).map(mode => {
            const current = closed === (mode === 'closed');
            return (
              <button
                key={mode}
                type="button"
                aria-pressed={current}
                onClick={() => {
                  const nextClosed = mode === 'closed';
                  if (nextClosed !== closed) {
                    setClosed(nextClosed);
                    resetScroll();
                  }
                }}
                className={`rounded-lg px-4 py-1.5 font-medium ${current
                  ? 'bg-[var(--color-surface-float)] text-[var(--color-text-primary)] shadow-sm'
                  : 'text-[var(--color-text-secondary)]'}`}
              >
                {t(`connections.${mode}`)}
                {current && !loading && !error && ` (${filtered.length})`}
              </button>
            );
          })}
        </div>
        {closed && (
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="group"
              aria-label={t('connections.closedWindow')}
              className="flex rounded-xl p-1 bg-[var(--color-fill-medium)]"
            >
              {CLOSED_WINDOWS.map(minutes => {
                const activeWindow = closedWindow === minutes;
                return (
                  <button
                    key={minutes}
                    type="button"
                    aria-pressed={activeWindow}
                    onClick={() => {
                      if (minutes !== closedWindow) {
                        setClosedWindow(minutes);
                        resetScroll();
                      }
                    }}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium transition-colors ${activeWindow
                      ? 'bg-[var(--color-surface-float)] text-[var(--color-text-primary)] shadow-sm'
                      : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]'}`}
                  >
                    {t('connections.windowMinutes', { minutes })}
                  </button>
                );
              })}
            </div>
            <button
              type="button"
              onClick={() => history.refetch()}
              disabled={history.isFetching}
              className="flex items-center gap-1.5 text-[#0071e3] disabled:opacity-60"
            >
              <RefreshCw size={14} className={history.isFetching ? 'animate-spin' : ''} />
              {t('connections.refresh')}
            </button>
          </div>
        )}
      </div>
      {closed && (
        <p className="px-1 text-xs" style={{ color: 'var(--color-text-tertiary)' }}>
          {t('connections.closedLimitHint')}
        </p>
      )}
      {filtered.length > 0 && errorMessage}

      {/* Search */}
      <div className="relative">
        <Search size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--color-text-tertiary)' }} />
        <input
          type="text"
          aria-label={t('connections.searchAria')}
          placeholder={t('connections.searchPlaceholder')}
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            resetScroll();
          }}
          className="w-full pl-10 pr-4 py-2.5 rounded-xl text-[15px] focus:outline-none transition-shadow"
          style={{
            background: 'var(--color-input-bg)',
            backdropFilter: 'blur(8px)',
            border: '1px solid var(--color-border)',
            color: 'var(--color-text-primary)',
          }}
        />
      </div>

      {/* Connections list */}
      {detail && (
        <ConnectionDetails {...detail} onClose={() => setDetail(null)} />
      )}
      <div className="liquid-glass-card rounded-xl overflow-hidden" style={{ boxShadow: '0 1px 3px rgba(0,0,0,0.08)' }}>
        <div
          ref={containerRef}
          onScroll={onScroll}
          className="max-h-[clamp(22rem,65dvh,46rem)] overflow-auto"
        >
        <table className="table-fixed w-full min-w-[62rem] text-sm" aria-rowcount={filtered.length + 1}>
          <thead
            className="sticky top-0 z-10 backdrop-blur-md"
            style={{ background: 'var(--color-surface-float)' }}
          >
            <tr style={{ borderBottom: '1px solid var(--color-separator)' }}>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-52" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.host')}</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-36" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.source')}</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-24" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.network')}</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-32" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.rule')}</th>
              <th className="text-left px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-36" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.chain')}</th>
              <th className="text-right px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-28 whitespace-nowrap" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.upload')}</th>
              <th className="text-right px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-28 whitespace-nowrap" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.download')}</th>
              <th className="text-right px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.06em] w-24 whitespace-nowrap" style={{ color: 'var(--color-text-secondary)' }}>{t('connections.col.duration')}</th>
              {!closed && <th className="px-4 py-3 w-14"></th>}
            </tr>
          </thead>
          {filtered.length > 0 && (
          <tbody>
              {topSpacer > 0 && (
                <tr aria-hidden="true">
                  <td colSpan={colCount} className="p-0 border-0" style={{ height: topSpacer }} />
                </tr>
              )}
              {visibleConnections.map((conn: Connection, offset: number) => {
                const sourcePort = formatPort(conn.metadata.sourcePort);
                const destinationPort = formatPort(conn.metadata.destinationPort);
                const src = conn.metadata.sourceIP && sourcePort
                  ? `${conn.metadata.sourceIP}:${sourcePort}`
                  : conn.metadata.sourceIP || '—';
                return (
                  <tr
                    key={conn.id}
                    aria-rowindex={startIndex + offset + 2}
                    onClick={() => setDetail(snapshot(conn))}
                    className="group cursor-pointer transition-colors hover:bg-[var(--color-fill-subtle)]"
                    style={{ height: ROW_HEIGHT, borderBottom: '1px solid var(--color-separator-subtle)' }}
                  >
                    <td className="px-4 py-1.5 align-middle">
                      <button
                        type="button"
                        title={t('connections.details')}
                        aria-haspopup="dialog"
                        className="flex w-full min-w-0 items-center gap-1.5 text-left text-[15px] leading-snug font-medium hover:underline"
                        style={{ color: 'var(--color-text-primary)' }}
                      >
                        <Info size={14} className="shrink-0 text-[#0071e3]" />
                        <span className="truncate">
                          {conn.metadata.host || conn.metadata.destinationIP}
                          {destinationPort && `:${destinationPort}`}
                        </span>
                      </button>
                      {conn.metadata.process && (
                        <div className="text-[11px] leading-tight truncate" style={{ color: 'var(--color-text-tertiary)' }}>{conn.metadata.process}</div>
                      )}
                    </td>
                    <td className="px-4 py-1.5 align-middle font-mono text-[13px] truncate" style={{ color: 'var(--color-text-secondary)' }}>
                      {src}
                    </td>
                    <td className="px-4 py-1.5 align-middle font-mono truncate text-[13px]" style={{ color: 'var(--color-text-tertiary)' }}>
                      {conn.metadata.network}/{conn.metadata.type}
                    </td>
                    <td className="px-4 py-1.5 align-middle text-[13px] truncate" style={{ color: 'var(--color-text-secondary)' }}>
                      {conn.rule}{conn.rulePayload && ` (${conn.rulePayload})`}
                    </td>
                    <td className="px-4 py-1.5 align-middle text-[13px] truncate" style={{ color: 'var(--color-text-tertiary)' }}>
                      {conn.chains?.join(' → ')}
                    </td>
                    <td className="px-4 py-1.5 align-middle text-right text-[13px] font-mono whitespace-nowrap truncate" style={{ color: '#0071e3' }}>{formatBytes(conn.upload)}</td>
                    <td className="px-4 py-1.5 align-middle text-right text-[13px] font-mono whitespace-nowrap truncate" style={{ color: '#34c759' }}>{formatBytes(conn.download)}</td>
                    <td className="px-4 py-1.5 align-middle text-right text-[13px] font-mono whitespace-nowrap truncate" style={{ color: 'var(--color-text-tertiary)' }}>{formatDuration(conn)}</td>
                    {!closed && <td className="px-4 py-1.5 align-middle whitespace-nowrap">
                      <button
                        type="button"
                        onClick={event => {
                          event.stopPropagation();
                          closeOneMutation.mutate(conn.id);
                        }}
                        aria-label={t('connections.closeAria', { target: conn.metadata.host || conn.id })}
                        className="p-1 rounded-lg opacity-60 group-hover:opacity-100 focus:opacity-100 transition-opacity"
                        style={{ color: '#ff3b30' }}
                      >
                        <X size={13} />
                      </button>
                    </td>}
                  </tr>
                );
              })}
              {bottomSpacer > 0 && (
                <tr aria-hidden="true">
                  <td colSpan={colCount} className="p-0 border-0" style={{ height: bottomSpacer }} />
                </tr>
              )}
          </tbody>
          )}
        </table>
        </div>
        {filtered.length === 0 && (
          <div className="text-center px-4 py-10 text-[15px]" style={{ color: 'var(--color-text-tertiary)' }}>
            {errorMessage || emptyText}
          </div>
        )}
      </div>
    </div>
  );
}

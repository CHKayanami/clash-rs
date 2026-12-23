import { memo, useCallback, useLayoutEffect, useRef, useState } from 'react';
import { Activity, Zap } from 'lucide-react';
import { useI18n } from '../hooks/useI18n';
import type { EcmpProxySummary, Proxy } from '../lib/api';
import { getLastDelay, getLatencyColor } from '../lib/proxies';

function getEcmpBadgeStyle(
  state: Exclude<EcmpProxySummary['state'], 'disabled'>
): { background: string; color: string } {
  switch (state) {
    case 'active':
      return { background: 'rgba(52,199,89,0.12)', color: '#34c759' };
    case 'warming':
    case 'cooling':
      return { background: 'rgba(255,149,0,0.12)', color: '#ff9500' };
    case 'observe':
      return { background: 'rgba(175,82,222,0.12)', color: '#af52de' };
    case 'paused':
      return { background: 'rgba(255,59,48,0.12)', color: '#ff3b30' };
  }
}

function getProxyTypeBadgeStyle(type: string): { background: string; color: string } {
  const t = type.toLowerCase();
  if (t === 'ss' || t === 'shadowsocks') return { background: 'rgba(175,82,222,0.1)', color: '#af52de' };
  if (t === 'vmess') return { background: 'rgba(0,113,227,0.1)', color: '#0071e3' };
  if (t === 'vless') return { background: 'rgba(50,173,230,0.1)', color: '#32ade6' };
  if (t === 'trojan') return { background: 'rgba(255,149,0,0.1)', color: '#ff9500' };
  if (t === 'socks5') return { background: 'rgba(52,199,89,0.1)', color: '#34c759' };
  if (t === 'http') return { background: 'rgba(255,69,58,0.1)', color: '#ff453a' };
  if (t === 'direct') return { background: 'rgba(52,199,89,0.1)', color: '#34c759' };
  if (t === 'reject') return { background: 'rgba(255,59,48,0.1)', color: '#ff3b30' };
  if (t === 'dns') return { background: 'rgba(100,100,100,0.1)', color: '#636366' };
  if (t === 'wireguard') return { background: 'rgba(88,86,214,0.1)', color: '#5856d6' };
  if (t === 'hysteria' || t === 'hysteria2') return { background: 'rgba(255,149,0,0.12)', color: '#ff9500' };
  if (t === 'tuic') return { background: 'rgba(0,149,255,0.1)', color: '#0095ff' };
  return { background: 'var(--color-fill-medium)', color: 'var(--color-text-secondary)' };
}

interface ProxyCardProps {
  proxy: Proxy;
  onTest: (name: string) => void;
  testing: boolean;
  disabled: boolean;
}

const ProxyCard = memo(function ProxyCard({ proxy, onTest, testing, disabled }: ProxyCardProps) {
  const { t } = useI18n();
  const delay = getLastDelay(proxy.history);
  const latencyColor = getLatencyColor(delay);
  const typeStyle = getProxyTypeBadgeStyle(proxy.type);

  return (
    <div
      className="flex min-w-0 h-16 items-center gap-3 px-4 py-3 rounded-xl border"
      style={{ background: 'var(--color-proxy-card-bg)', borderColor: 'var(--color-separator)' }}
    >
      <div className="flex-1 min-w-0">
        <div title={proxy.name} className="text-[13px] font-medium truncate" style={{ color: 'var(--color-text-primary)' }}>
          {proxy.name}
        </div>
        <div className="flex items-center gap-1.5 mt-0.5">
          <span
            className="text-[10px] font-semibold px-1.5 py-0.5 rounded-full"
            style={typeStyle}
          >
            {proxy.type}
          </span>
          {proxy.ecmp?.enabled && proxy.ecmp.state !== 'disabled' && (
            <span
              className="inline-flex items-center gap-0.5 text-[10px] font-semibold px-1.5 py-0.5 rounded-full flex-shrink-0"
              style={getEcmpBadgeStyle(proxy.ecmp.state)}
              title={t('ecmp.proxyBadgeTooltip', {
                state: t(`ecmp.state.${proxy.ecmp.state}`),
                available: proxy.ecmp.available,
                cooling: proxy.ecmp.cooling,
                inUse: proxy.ecmp.in_use,
                issued: proxy.ecmp.issued,
              })}
            >
              <Zap size={9} />
              <span>
                ECMP
                {proxy.ecmp.available > 0 ? ` · ${proxy.ecmp.available}` : ''}
              </span>
            </span>
          )}
          <div className="w-1.5 h-1.5 rounded-full flex-shrink-0" style={{ background: latencyColor }} />
          <span className="text-[11px] font-mono" style={{ color: latencyColor }}>
            {delay === undefined ? '—' : delay === 0 ? t('common.timeout') : `${delay}ms`}
          </span>
        </div>
      </div>
      <button
        onClick={() => onTest(proxy.name)}
        disabled={disabled || testing}
        title={t('proxies.testLatency')}
        aria-label={t('proxies.testLatencyAria', { name: proxy.name })}
        className="flex-shrink-0 p-1.5 rounded-full disabled:opacity-40 transition-colors"
        style={{ background: 'rgba(52,199,89,0.1)', color: '#34c759' }}
      >
        <Activity size={12} className={testing ? 'animate-pulse' : ''} />
      </button>
    </div>
  );
});

interface ProxyGridProps {
  filterKey: string;
  provider?: string;
  proxies: Proxy[];
  testing: boolean;
  updating: boolean;
  pending: ReadonlySet<string>;
  onTest: (name: string, provider?: string) => void;
}

// Keep two extra rows on each side of the visible window.
const ROW = 72;
const VISIBLE_ROWS = 7;
const OVERSCAN = 2;

export const ProxyGrid = memo(function ProxyGrid({
  filterKey, provider, proxies, testing, updating, pending, onTest,
}: ProxyGridProps) {
  const testProxy = useCallback((name: string) => onTest(name, provider), [onTest, provider]);
  const viewport = useRef<HTMLDivElement>(null);
  const [columns, setColumns] = useState(1);
  const [row, setRow] = useState(0);
  useLayoutEffect(() => {
    const element = viewport.current!;
    const resize = () => setColumns(Math.max(1, Math.min(3, Math.floor(element.clientWidth / 240))));
    const observer = new ResizeObserver(resize);
    observer.observe(element);
    resize();
    return () => observer.disconnect();
  }, []);

  useLayoutEffect(() => {
    viewport.current!.scrollTop = 0;
    setRow(0);
  }, [filterKey]);

  const rows = Math.ceil(proxies.length / columns);
  const virtual = proxies.length > 60;
  const top = Math.min(row, Math.max(0, rows - VISIBLE_ROWS));
  const start = virtual ? Math.max(0, top - OVERSCAN) : 0;
  const end = virtual ? Math.min(rows, top + VISIBLE_ROWS + OVERSCAN) : rows;
  const visible = virtual ? proxies.slice(start * columns, end * columns) : proxies;

  return (
    <div
      ref={viewport}
      className={virtual ? 'overflow-y-auto' : ''}
      style={{ maxHeight: virtual ? VISIBLE_ROWS * ROW : undefined }}
      onScroll={(event) => setRow(Math.floor(event.currentTarget.scrollTop / ROW))}
    >
      <div
        className="grid gap-2"
        style={{
          gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`,
          paddingTop: start * ROW,
          paddingBottom: (rows - end) * ROW,
        }}
      >
        {visible.map((proxy) => (
          <ProxyCard
            key={proxy.id}
            proxy={proxy}
            testing={testing || pending.has(proxy.name)}
            disabled={updating}
            onTest={testProxy}
          />
        ))}
      </div>
    </div>
  );
});

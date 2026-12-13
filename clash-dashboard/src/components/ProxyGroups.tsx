import { useEffect, useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { getProxies, getProxyProviders, selectProxy, getGroupDelay } from '../lib/api';
import { RefreshCw, ChevronDown, ChevronUp, Check } from 'lucide-react';
import type { Proxy } from '../lib/api';
import { useI18n } from '../hooks/useI18n';
import { TEST_URL, TEST_TIMEOUT, getLastDelay, getLatencyColor, proxiesInConfigOrder } from '../lib/proxies';

function memberTitle(name: string, proxy?: Proxy) {
  const source = proxy?.['provider-name'];
  return source ? `${name} · ${source}` : name;
}

function getGroupAccentColor(type: string): string {
  if (type === 'Selector') return '#0071e3';
  if (type === 'URLTest') return '#34c759';
  if (type === 'Fallback') return '#ff9500';
  if (type === 'LoadBalance') return '#af52de';
  if (type === 'Smart') return '#00c7be';
  return '#8e8e93';
}

function getTypeBadgeStyle(type: string): { background: string; color: string } {
  if (type === 'Selector') return { background: 'rgba(0,113,227,0.1)', color: '#0071e3' };
  if (type === 'URLTest') return { background: 'rgba(52,199,89,0.1)', color: '#34c759' };
  if (type === 'Fallback') return { background: 'rgba(255,149,0,0.1)', color: '#ff9500' };
  if (type === 'LoadBalance') return { background: 'rgba(175,82,222,0.1)', color: '#af52de' };
  if (type === 'Smart') return { background: 'rgba(0,199,190,0.1)', color: '#00c7be' };
  return { background: 'var(--color-fill-medium)', color: 'var(--color-text-secondary)' };
}

interface ProxyGroupsProps {
  mode: string;
}

export function ProxyGroups({ mode }: ProxyGroupsProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [testingGroups, setTestingGroups] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const { data, isLoading } = useQuery({
    queryKey: ['proxies'],
    queryFn: getProxies,
    refetchInterval: 30000,
  });

  const { data: providersData } = useQuery({
    queryKey: ['providers'],
    queryFn: getProxyProviders,
    refetchInterval: 60000,
  });

  const selectMutation = useMutation({
    mutationFn: ({ group, proxy }: { group: string; proxy: string; id: string }) =>
      selectProxy(group, proxy),
    onMutate: async ({ group, proxy, id }) => {
      await queryClient.cancelQueries({ queryKey: ['proxies'] });
      const previous = queryClient.getQueryData<{ proxies: Record<string, Proxy> }>(['proxies']);
      queryClient.setQueryData<{ proxies: Record<string, Proxy> }>(['proxies'], (old) => {
        const current = old?.proxies[group];
        if (!old || !current) return old;
        return {
          ...old,
          proxies: { ...old.proxies, [group]: { ...current, now: proxy, nowId: id } },
        };
      });
      return { previous };
    },
    onError: (_err, _vars, ctx) => {
      if (ctx?.previous) queryClient.setQueryData(['proxies'], ctx.previous);
      queryClient.invalidateQueries({ queryKey: ['proxies'] });
    },
  });

  const allGroups = useMemo(() => proxiesInConfigOrder(data?.proxies ?? {}, 'groups'), [data]);
  const byId = useMemo(() => {
    const members = new Map<string, Proxy>();
    for (const provider of Object.values(providersData?.providers ?? {})) {
      if (provider.vehicleType === 'Compatible') continue;
      for (const proxy of provider.proxies ?? []) members.set(proxy.id, proxy);
    }
    for (const proxy of Object.values(data?.proxies ?? {})) members.set(proxy.id, proxy);
    return members;
  }, [data, providersData]);

  // The two endpoints can straddle a provider refresh. Retry once per mismatch.
  const missingMembers = !!providersData && allGroups.some(group =>
    (group.nowId && !byId.has(group.nowId)) || group.allIds?.some(id => !byId.has(id))
  );
  useEffect(() => {
    if (!missingMembers) return;
    for (const key of ['proxies', 'providers']) {
      void queryClient.refetchQueries({ queryKey: [key] }, { cancelRefetch: false });
    }
  }, [missingMembers, queryClient]);

  const groups = mode === 'global'
    ? allGroups.filter((g) => g.name.toUpperCase() === 'GLOBAL')
    : mode === 'rule'
      ? allGroups.filter((g) => g.name.toUpperCase() !== 'GLOBAL')
      : [];

  function toggleExpanded(name: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  }

  async function testGroupDelay(group: Proxy) {
    if (!group.all) return;
    setTestingGroups((s) => new Set(s).add(group.name));
    setExpanded((prev) => new Set(prev).add(group.name));
    try {
      await getGroupDelay(group.name, TEST_URL, TEST_TIMEOUT);
    } catch {
      // Failed tests also update history; refresh it below.
    } finally {
      await Promise.all([
        queryClient.refetchQueries({ queryKey: ['proxies'] }),
        queryClient.refetchQueries({ queryKey: ['providers'] }),
      ]);
      setTestingGroups((s) => { const next = new Set(s); next.delete(group.name); return next; });
    }
  }

  if (isLoading) {
    return <div className="text-[13px]" style={{ color: 'var(--color-text-secondary)' }}>{t('proxyGroups.loading')}</div>;
  }

  if (mode === 'direct' || groups.length === 0) {
    return (
      <div className="flex flex-col items-center gap-2 py-4 text-center">
        <div className="text-2xl">⚡️</div>
        <div className="text-[13px]" style={{ color: 'var(--color-text-secondary)' }}>
          {mode === 'direct' ? t('proxyGroups.directModeEmpty') : t('proxyGroups.noGroupsForMode')}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {groups.map((group) => {
        const { all, allIds } = group;
        if (!all || !allIds) return null;
        const isTesting = testingGroups.has(group.name);
        const isExpanded = expanded.has(group.name);
        const isSelector = group.type === 'Selector';
        const accentColor = getGroupAccentColor(group.type);
        const typeBadge = getTypeBadgeStyle(group.type);
        const current = group.nowId ? byId.get(group.nowId) : undefined;
        const headerLatency = getLastDelay(group.nowId ? current?.history : group.history);
        const headerLatencyColor = getLatencyColor(headerLatency);

        return (
          <div
            key={group.name}
            className="rounded-xl overflow-hidden border"
            style={{ borderColor: 'var(--color-separator)', background: 'var(--color-proxy-card-bg)' }}
          >
            <div className="flex">
              <div className="w-1 flex-shrink-0" style={{ background: accentColor }} />
              <div className="flex-1">
                <div
                  className="px-4 py-3 flex items-center justify-between cursor-pointer"
                  style={{ minHeight: 48 }}
                  onClick={() => toggleExpanded(group.name)}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="font-semibold text-[14px] truncate" style={{ color: 'var(--color-text-primary)' }}>
                      {group.name}
                    </span>
                    <span
                      className="text-[11px] font-semibold px-2 py-0.5 rounded-full flex-shrink-0"
                      style={typeBadge}
                    >
                      {group.type}
                    </span>
                    {group.now && (
                      <span
                        title={memberTitle(group.now, current)}
                        className="text-[13px] truncate"
                        style={{ color: 'var(--color-text-secondary)' }}
                      >
                        {group.now}
                      </span>
                    )}
                    {headerLatency !== undefined && (
                      <span className="text-[11px] font-mono flex-shrink-0" style={{ color: headerLatencyColor }}>
                        {headerLatency === 0 ? t('common.timeout') : `${headerLatency}ms`}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 flex-shrink-0 ml-2">
                    <button
                      onClick={(e) => { e.stopPropagation(); testGroupDelay(group); }}
                      disabled={isTesting}
                      className="flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium disabled:opacity-50"
                      style={{ background: 'var(--color-fill-subtle)', color: 'var(--color-text-secondary)' }}
                    >
                      <RefreshCw size={11} className={isTesting ? 'animate-spin' : ''} />
                      {isTesting ? t('common.testing') : t('common.test')}
                    </button>
                    {isExpanded
                      ? <ChevronUp size={15} style={{ color: 'var(--color-text-secondary)' }} />
                      : <ChevronDown size={15} style={{ color: 'var(--color-text-secondary)' }} />
                    }
                  </div>
                </div>

                {isExpanded && (
                  <div className="px-4 pb-4 border-t pt-3" style={{ borderColor: 'var(--color-separator)' }}>
                    {!isSelector && (
                      <p className="text-[11px] mb-2.5" style={{ color: 'var(--color-text-tertiary)' }}>
                        {t('proxyGroups.autoSelectedHint')}
                      </p>
                    )}
                    <div className="grid grid-cols-3 sm:grid-cols-4 gap-1.5">
                      {all.map((proxyName, index) => {
                        const id = allIds[index];
                        const proxy = byId.get(id);
                        const latency = getLastDelay(proxy?.history);
                        const isSelected = group.nowId === id;
                        const latencyColor = getLatencyColor(latency);
                        const inner = (
                          <>
                            <div className="flex items-center gap-1 mb-0.5">
                              {isSelected && <Check size={11} className="text-white flex-shrink-0" />}
                              <div
                                title={memberTitle(proxyName, proxy)}
                                className="text-[12px] font-medium truncate"
                                style={{ color: isSelected ? 'white' : 'var(--color-text-primary)' }}
                              >
                                {proxyName}
                              </div>
                            </div>
                            <div className="flex items-center gap-1">
                              <div
                                className="w-1.5 h-1.5 rounded-full flex-shrink-0"
                                style={{ background: isSelected ? 'rgba(255,255,255,0.7)' : latencyColor }}
                              />
                              <span
                                className="text-[10px] font-mono"
                                style={{ color: isSelected ? 'rgba(255,255,255,0.8)' : latencyColor }}
                              >
                                {latency === undefined ? '—' : latency === 0 ? t('common.timeout') : `${latency}ms`}
                              </span>
                            </div>
                          </>
                        );

                        const chipStyle = {
                          ...(isSelected
                            ? { background: '#0071e3', borderColor: '#0071e3' }
                            : { background: 'var(--color-input-focus-bg)', borderColor: 'var(--color-separator)' }),
                        };

                        return isSelector ? (
                          <button
                            key={id}
                            onClick={() => selectMutation.mutate({ group: group.name, proxy: proxyName, id })}
                            className="px-3 py-2 rounded-lg text-left border transition-all"
                            style={{ ...chipStyle, cursor: 'pointer' }}
                          >
                            {inner}
                          </button>
                        ) : (
                          <div
                            key={id}
                            className="px-3 py-2 rounded-lg text-left border"
                            style={chipStyle}
                          >
                            {inner}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

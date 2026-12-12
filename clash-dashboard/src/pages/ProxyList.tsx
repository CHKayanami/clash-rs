import { useDeferredValue, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, ChevronDown, RefreshCw, Search, Zap } from 'lucide-react';
import { getProxies, getProxyProviders, type Proxy, type ProxyProvider } from '../lib/api';
import { getLastDelay, proxiesInConfigOrder } from '../lib/proxies';
import { useI18n } from '../hooks/useI18n';
import { useProxyActions } from '../hooks/useProxyActions';
import { ProxyGrid } from '../components/ProxyGrid';

interface Section {
  provider?: ProxyProvider;
  nodes: Proxy[];
}

const control = 'rounded-xl border border-[var(--color-separator)] bg-[var(--color-proxy-card-bg)] px-3 py-2 text-[13px]';
const button = 'flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-medium disabled:opacity-50';
const secondary = 'text-[var(--color-text-secondary)] text-[13px]';

function latency(proxy: Proxy) {
  return getLastDelay(proxy.history) || Infinity;
}

export function ProxyList() {
  const { t, dateLocale } = useI18n();
  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('');
  const [aliveOnly, setAliveOnly] = useState(false);
  const [sort, setSort] = useState('default');
  const [collapsed, setCollapsed] = useState(new Set<string>());
  const proxies = useQuery({ queryKey: ['proxies'], queryFn: getProxies, refetchInterval: 30000 });
  const sources = useQuery({ queryKey: ['providers'], queryFn: getProxyProviders, refetchInterval: 60000 });

  const nodes = useMemo(() => proxiesInConfigOrder(proxies.data?.proxies ?? {}, 'static'), [proxies.data]);
  const { providers, sections, protocols } = useMemo(() => {
    const providers = Object.values(sources.data?.providers ?? {})
      .filter(p => p.vehicleType !== 'Compatible')
      .sort((a, b) => a.name.localeCompare(b.name));
    const sections: Section[] = [{ nodes }, ...providers.map(provider => ({ provider, nodes: provider.proxies ?? [] }))];
    const types = new Set<string>();
    for (const section of sections) for (const p of section.nodes) types.add(p.type);
    return { providers, sections, protocols: [...types].sort() };
  }, [nodes, sources.data]);

  const actions = useProxyActions(nodes, providers);
  const query = useDeferredValue(search.trim().toLowerCase());
  const filtering = !!(query || protocol || aliveOnly);
  const visible = useMemo(() => sections.map(({ provider, nodes }) => {
    const matches = filtering ? nodes.filter(p =>
      (!query || p.name.toLowerCase().includes(query)) &&
      (!protocol || p.type === protocol) &&
      (!aliveOnly || p.alive === true)
    ) : nodes;
    if (sort !== 'default' && !collapsed.has(provider?.name ?? '')) {
      const sorted = filtering ? matches : [...nodes];
      if (sort === 'delay') sorted.sort((a, b) => latency(a) - latency(b));
      else sorted.sort((a, b) => a.name.localeCompare(b.name));
      return { provider, matches: sorted, total: nodes.length };
    }
    return { provider, matches, total: nodes.length };
  }).filter(section => !filtering || section.matches.length),
  [sections, query, protocol, aliveOnly, sort, filtering, collapsed]);

  function toggle(name: string) {
    setCollapsed(previous => {
      const next = new Set(previous);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  }

  const loading = proxies.isLoading || sources.isLoading;
  const failed = proxies.isError || sources.isError;
  const providerSummary = t(providers.length === 1 ? 'proxies.providerCountOne' : 'proxies.providerCountMany', { count: providers.length });
  const canTest = !loading && !failed && sections.some(s => s.nodes.length > 0);
  const filterKey = JSON.stringify([query, protocol, aliveOnly, sort]);

  return (
    <div className="p-4 sm:p-6 space-y-6 text-[var(--color-text-primary)]">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{t('proxies.title')}</h1>
          {!loading && !failed && <p className={secondary}>{t('proxies.summary', { staticCount: nodes.length, providerSummary })}</p>}
        </div>
        <button
          className={`${button} bg-[var(--color-fill-subtle)]`}
          onClick={() => actions.mutate({ kind: 'all' })}
          disabled={!canTest || actions.busy}
        >
          <Zap size={14} className={actions.testingAll ? 'animate-pulse' : ''} />
          {actions.testingAll ? t('common.testingAll') : t('common.testAll')}
        </button>
      </div>

      {loading && <p className={secondary}>{t('proxies.loading')}</p>}
      {failed && <p role="alert" className="text-sm text-red-500">{t('proxies.loadError')}</p>}
      {actions.error && <p role="alert" className="break-words text-sm text-red-500">{actions.error}</p>}
      {proxies.data && sources.data && <>
        <div className="flex gap-2 items-center flex-wrap">
          <label className={`${control} flex flex-1 min-w-44 items-center gap-2`}>
            <Search size={15} />
            <input type="search" aria-label={t('proxies.search')} placeholder={t('proxies.search')}
              className="w-full min-w-0 bg-transparent outline-none" value={search} onChange={e => setSearch(e.target.value)} />
          </label>
          <select className={control} aria-label={t('proxies.protocol')} value={protocol} onChange={e => setProtocol(e.target.value)}>
            <option value="">{t('proxies.protocol')}</option>
            {protocol && !protocols.includes(protocol) && <option>{protocol}</option>}
            {protocols.map(type => <option key={type}>{type}</option>)}
          </select>
          <select className={control} aria-label={t('proxies.sort')} value={sort} onChange={e => setSort(e.target.value)}>
            <option value="default">{t('proxies.defaultOrder')}</option>
            <option value="delay">{t('proxies.byDelay')}</option>
            <option value="name">{t('proxies.byName')}</option>
          </select>
          <label className="flex gap-1.5 items-center text-[13px] px-1">
            <input type="checkbox" checked={aliveOnly} onChange={e => setAliveOnly(e.target.checked)} />
            {t('proxies.aliveOnly')}
          </label>
        </div>
        {!visible.length && <p className={secondary}>{t('proxies.noMatches')}</p>}
        {visible.map(({ provider, matches, total }) => {
          const name = provider?.name;
          const state = actions.forSection(name);
          const busy = state.updating || state.testing || state.pending.size > 0;
          const folded = provider && collapsed.has(provider.name);
          const title = name ?? t('proxies.staticSection');
          return (
            <section key={provider ? 'provider:' + name : 'static'} className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[17px] font-semibold min-w-0 break-all">
                  {provider ? (
                    <button className="flex items-center gap-1" aria-expanded={!folded} onClick={() => toggle(provider.name)}>
                      <ChevronDown size={16} className={folded ? '-rotate-90' : ''} />{title}
                    </button>
                  ) : title}
                </h2>
                {provider && <span className="text-[11px] bg-[var(--color-fill-medium)] rounded-full px-2">{provider.vehicleType}</span>}
                <span className={secondary}>
                  {t(total === 1 ? 'proxies.proxyCountOne' : 'proxies.proxyCountMany', { count: filtering ? `${matches.length}/${total}` : total })}
                </span>
                {provider?.updatedAt && <span className={secondary}>{t('proxies.updatedAt', { time: new Date(provider.updatedAt).toLocaleTimeString(dateLocale) })}</span>}
                {provider && <div className="flex gap-2 ml-auto">
                  <button className={`${button} bg-green-500/10 text-green-500`} disabled={busy || !total}
                    onClick={() => actions.mutate({ kind: 'test', provider: provider.name })}>
                    <Activity size={13} className={state.testing ? 'animate-pulse' : ''} />
                    {state.testing ? t('common.testing') : t('common.testAll')}
                  </button>
                  <button className={`${button} bg-blue-500/10 text-blue-500`} disabled={busy}
                    onClick={() => actions.mutate({ kind: 'update', provider: provider.name })}>
                    <RefreshCw size={13} className={state.updating ? 'animate-spin' : ''} />
                    {state.updating ? t('common.updating') : t('common.update')}
                  </button>
                </div>}
              </div>
              {!folded && (matches.length
                ? <ProxyGrid filterKey={filterKey} proxies={matches} {...state} />
                : <p className={secondary}>{provider ? t('proxies.noProxiesInProvider') : t('proxies.noStaticDesc')}</p>)}
            </section>
          );
        })}
        {!providers.length && !filtering && <p className={secondary}>{t('proxies.noProvidersDesc')}</p>}
      </>}
    </div>
  );
}

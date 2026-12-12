import { useCallback, useState } from 'react';
import { useMutation, useMutationState, useQueryClient } from '@tanstack/react-query';
import {
  batchHealthcheck, getProviderProxyDelay, getProxyDelay, healthcheckProvider, updateProxyProvider,
  type Proxy, type ProxyProvider,
} from '../lib/api';
import { TEST_TIMEOUT, TEST_URL } from '../lib/proxies';
import { useI18n } from './useI18n';

type Action =
  | { kind: 'all' }
  | { kind: 'test' | 'update'; provider: string }
  | { kind: 'single'; provider?: string; name: string };

const mutationKey = ['proxy-actions'];
const noTests: ReadonlySet<string> = new Set();

export function useProxyActions(nodes: Proxy[], providers: ProxyProvider[]) {
  const { t } = useI18n();
  const client = useQueryClient();
  const [error, setError] = useState('');
  const pending = useMutationState({
    filters: { mutationKey, status: 'pending' },
    select: (mutation) => mutation.state.variables as Action,
  });

  async function testAll() {
    const jobs = providers.filter(p => p.proxies?.length).map(p => ({
      label: p.name, request: healthcheckProvider(p.name) as Promise<unknown>,
    }));
    if (nodes.length) {
      jobs.push({
        label: t('proxies.staticSection'),
        request: batchHealthcheck(nodes.map(p => p.name), TEST_URL, TEST_TIMEOUT),
      });
    }
    const results = await Promise.allSettled(jobs.map(job => job.request));
    const failed = jobs.filter((_, index) => results[index].status === 'rejected');
    if (failed.length) throw new Error(failed.map(job => job.label).join(', '));
  }

  const { mutate } = useMutation({
    mutationKey,
    mutationFn: async (action: Action) => {
      switch (action.kind) {
        case 'all': return testAll();
        case 'update': return updateProxyProvider(action.provider);
        case 'test': return healthcheckProvider(action.provider);
        case 'single':
          if (action.provider !== undefined) {
            await getProviderProxyDelay(action.provider, action.name, TEST_URL, TEST_TIMEOUT);
          } else {
            await getProxyDelay(action.name, TEST_URL, TEST_TIMEOUT);
          }
      }
    },
    onMutate: () => setError(''),
    onError: (err, action) => {
      const label = action.kind === 'single' ? action.name : action.kind === 'all' ? '' : action.provider;
      const reason = [label, err.message].filter(Boolean).join(' · ');
      setError(t(action.kind === 'update' ? 'proxies.updateFailed' : 'proxies.testFailed', { reason }));
    },
    onSettled: async (_, __, action) => {
      // Timeouts also write history. A refreshed subscription can change group members.
      const keys = action.kind === 'single'
        ? [action.provider === undefined ? 'proxies' : 'providers']
        : ['proxies', 'providers'];
      await Promise.all(keys.map(key => client.invalidateQueries({ queryKey: [key] })));
    },
  });

  const onTest = useCallback((name: string, provider?: string) => {
    mutate({ kind: 'single', provider, name });
  }, [mutate]);

  const testingAll = pending.some(action => action.kind === 'all');
  function forSection(provider?: string) {
    let singles: Set<string> | undefined;
    let testing = testingAll;
    let updating = false;
    for (const action of pending) {
      if (action.kind === 'all' || action.provider !== provider) continue;
      if (action.kind === 'single') (singles ??= new Set()).add(action.name);
      if (action.kind === 'test') testing = true;
      if (action.kind === 'update') updating = true;
    }
    return { provider, testing, updating, pending: singles ?? noTests, onTest };
  }

  return { mutate, testingAll, busy: pending.length > 0, forSection, error };
}

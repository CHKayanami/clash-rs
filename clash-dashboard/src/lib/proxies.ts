import type { Proxy } from './api';

export const TEST_URL = 'http://www.gstatic.com/generate_204';
export const TEST_TIMEOUT = 5000;
const GROUP_TYPES = ['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Smart'];

// The registry is a hash map. GLOBAL.all preserves the configured order.
export function proxiesInConfigOrder(registry: Record<string, Proxy>, kind: 'static' | 'groups') {
  const remaining = new Map<string, Proxy>();
  for (const proxy of Object.values(registry)) {
    if (GROUP_TYPES.includes(proxy.type) === (kind === 'groups')) remaining.set(proxy.name, proxy);
  }
  const ordered: Proxy[] = [];
  for (const name of registry.GLOBAL?.all ?? []) {
    const proxy = remaining.get(name);
    if (proxy) {
      ordered.push(proxy);
      remaining.delete(name);
    }
  }
  return ordered.concat([...remaining.values()].sort((a, b) => a.name.localeCompare(b.name)));
}

export function getLatencyColor(delay: number | undefined): string {
  if (!delay || delay === 0) return '#8e8e93';
  if (delay < 200) return '#34c759';
  if (delay < 500) return '#ff9500';
  return '#ff3b30';
}

export function getLastDelay(history: Proxy['history'] | undefined): number | undefined {
  if (!history || history.length === 0) return undefined;
  return history[history.length - 1]?.delay;
}

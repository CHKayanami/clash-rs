import { HashRouter as BrowserRouter, Routes, Route } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ApiError } from './lib/api';
import { I18nProvider } from './i18n/I18nProvider';
import { Layout } from './components/Layout';
import { Overview } from './pages/Overview';
import { ProxyList } from './pages/ProxyList';
import { Connections } from './pages/Connections';
import { Flows } from './pages/Flows';
import { Rules } from './pages/Rules';
import { Logs } from './pages/Logs';
import { DNS } from './pages/DNS';
import { Ebpf } from './pages/Ebpf';
import { Ecmp } from './pages/Ecmp';
import { Settings } from './pages/Settings';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        if (error instanceof ApiError && error.status === 401) {
          return false;
        }
        return failureCount < 1;
      },
      staleTime: 5000,
    },
  },
});

export default function App() {
  return (
    <I18nProvider>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<Layout />}>
              <Route index element={<Overview />} />
              <Route path="proxies" element={<ProxyList />} />
              <Route path="providers" element={<ProxyList />} />
              <Route path="connections" element={<Connections />} />
              <Route path="flows" element={<Flows />} />
              <Route path="rules" element={<Rules />} />
              <Route path="logs" element={<Logs />} />
              <Route path="dns" element={<DNS />} />
              <Route path="ebpf" element={<Ebpf />} />
              <Route path="ecmp" element={<Ecmp />} />
              <Route path="settings" element={<Settings />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </QueryClientProvider>
    </I18nProvider>
  );
}

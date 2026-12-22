import { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
import { useI18n } from '../hooks/useI18n';
import { formatBytes, formatEndpoint, formatPort } from '../lib/utils';
import type { Connection } from '../lib/api';

interface Props {
  connection: Connection;
  duration: string;
  ended: boolean;
  onClose: () => void;
}

interface Field {
  label: string;
  value?: string;
  mono?: boolean;
}

export function ConnectionDetails({ connection, duration, ended, onClose }: Props) {
  const { t, dateLocale } = useI18n();
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropPress = useRef(false);
  useEffect(() => {
    const element = dialog.current!;
    if (!element.open) element.showModal();
    return () => element.close();
  }, []);

  const { metadata: m, closedAt } = connection;
  const destinationPort = formatPort(m.destinationPort);
  const sourcePort = formatPort(m.sourcePort);
  const targetHost = m.host || m.destinationIP;
  const subtitle = targetHost && destinationPort
    ? formatEndpoint(targetHost, destinationPort)
    : targetHost;

  const uploadExact = `${connection.upload.toLocaleString(dateLocale)} B`;
  const downloadExact = `${connection.download.toLocaleString(dateLocale)} B`;

  const metrics = [
    {
      label: t('connections.col.upload'),
      value: formatBytes(connection.upload),
      title: uploadExact,
      color: '#0071e3',
    },
    {
      label: t('connections.col.download'),
      value: formatBytes(connection.download),
      title: downloadExact,
      color: '#34c759',
    },
    {
      label: t('connections.col.duration'),
      value: duration,
      title: duration,
    },
  ];

  const fields: Field[] = [
    { label: t('connections.col.host'), value: m.host, mono: true },
    { label: t('connections.destinationIP'), value: m.destinationIP, mono: true },
    { label: t('connections.destinationPort'), value: destinationPort, mono: true },
    { label: t('connections.col.source'), value: m.sourceIP, mono: true },
    { label: t('connections.sourcePort'), value: sourcePort, mono: true },
    { label: t('connections.col.network'), value: `${m.network} / ${m.type}`, mono: true },
    { label: t('connections.col.rule'), value: connection.rule },
    { label: t('connections.payload'), value: connection.rulePayload, mono: true },
    { label: t('connections.col.chain'), value: connection.chains?.join(' → ') },
    { label: t('connections.start'), value: new Date(connection.start).toLocaleString(dateLocale), mono: true },
    { label: t('connections.closedAt'), value: closedAt ? new Date(closedAt).toLocaleString(dateLocale) : undefined, mono: true },
    { label: t('connections.col.upload'), value: uploadExact, mono: true },
    { label: t('connections.col.download'), value: downloadExact, mono: true },
    { label: t('connections.process'), value: m.processPath || m.process, mono: true },
    { label: t('connections.user'), value: m.inboundUser },
    { label: t('connections.sniffed'), value: m.sniffedDomain || m.sniffHost, mono: true },
    { label: t('connections.mapped'), value: m.mappedDomain, mono: true },
    { label: t('connections.country'), value: m.country },
    { label: 'ASN', value: m.asn },
    { label: 'ID', value: connection.id, mono: true },
  ];

  return (
    <dialog
      ref={dialog}
      aria-labelledby="connection-details-title"
      onCancel={onClose}
      onPointerDown={event => {
        backdropPress.current = event.target === event.currentTarget;
      }}
      onPointerCancel={() => { backdropPress.current = false; }}
      onClick={event => {
        if (backdropPress.current && event.target === event.currentTarget) onClose();
        backdropPress.current = false;
      }}
      className="m-auto w-[min(32rem,92vw)] overflow-hidden rounded-2xl p-0 shadow-xl backdrop:bg-black/40"
      style={{ background: 'var(--color-surface-float)', color: 'var(--color-text-primary)' }}
    >
      <div className="max-h-[85dvh] overflow-y-auto overscroll-contain">
        <div
          className="sticky top-0 z-10 flex items-center justify-between gap-3 px-5 py-3.5 border-b border-[var(--color-separator)]"
          style={{ background: 'var(--color-surface-float)' }}
        >
          <div className="min-w-0">
            <h2 id="connection-details-title" className="font-semibold leading-tight">{t('connections.details')}</h2>
            {subtitle && (
              <p className="mt-0.5 truncate font-mono text-xs text-[var(--color-text-secondary)]" title={subtitle}>
                {subtitle}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('common.close')}
            className="shrink-0 rounded-full p-2 hover:bg-[var(--color-fill-medium)]"
          >
            <X size={16} />
          </button>
        </div>

        <div className="px-5 py-4 space-y-3">
          {ended && (
            <p role="status" className="rounded-xl bg-[var(--color-fill-subtle)] px-3.5 py-2 text-xs text-[var(--color-text-secondary)]">
              {t('connections.lastSeen')}
            </p>
          )}

          <div className="grid grid-cols-3 gap-2">
            {metrics.map(({ label, value, title, color }) => (
              <div
                key={label}
                className="rounded-xl bg-[var(--color-fill-subtle)] px-2 sm:px-3 py-2.5 text-center"
              >
                <div className="text-[11px] font-medium text-[var(--color-text-secondary)]">{label}</div>
                <div
                  className="mt-0.5 truncate font-mono text-xs sm:text-[13px] font-semibold whitespace-nowrap select-text"
                  style={color ? { color } : undefined}
                  title={title}
                >
                  {value}
                </div>
              </div>
            ))}
          </div>

          <dl className="rounded-xl bg-[var(--color-fill-subtle)] px-4 text-sm">
            {fields.map(({ label, value, mono }) => value && (
              <div
                key={label}
                className="flex items-start justify-between gap-4 py-2.5 border-t first:border-t-0 border-[var(--color-separator)]"
              >
                <dt className="shrink-0 text-[var(--color-text-secondary)]">{label}</dt>
                <dd
                  className={`min-w-0 text-right whitespace-pre-wrap [overflow-wrap:anywhere] select-text ${
                    mono ? 'font-mono text-[13px]' : ''
                  }`}
                >
                  {value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      </div>
    </dialog>
  );
}

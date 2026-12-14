import { useCallback, useEffect, useRef, useState } from 'react';
import type { UIEvent } from 'react';

interface VirtualRowsOptions {
  count: number;
  rowHeight: number;
  overscan?: number;
  defaultViewportHeight?: number;
}

export function useVirtualRows<T extends HTMLElement = HTMLDivElement>({
  count,
  rowHeight,
  overscan = 8,
  defaultViewportHeight = 520,
}: VirtualRowsOptions) {
  const containerRef = useRef<T>(null);
  const [scrollRow, setScrollRow] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(defaultViewportHeight);

  useEffect(() => {
    const element = containerRef.current;
    if (!element || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => {
      const height = element.clientHeight;
      if (height > 0) {
        setViewportHeight(prev => (prev === height ? prev : height));
      }
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const onScroll = useCallback(
    (event: UIEvent<T>) => {
      const nextRow = Math.max(0, Math.floor(event.currentTarget.scrollTop / rowHeight));
      setScrollRow(prev => (prev === nextRow ? prev : nextRow));
    },
    [rowHeight],
  );

  const resetScroll = useCallback(() => {
    if (containerRef.current) {
      containerRef.current.scrollTop = 0;
    }
    setScrollRow(0);
  }, []);

  const visibleRows = Math.max(1, Math.ceil(viewportHeight / rowHeight) + 1);
  const maxStartRow = Math.max(0, count - visibleRows);
  const clampedRow = Math.min(scrollRow, maxStartRow);
  const startIndex = Math.max(0, clampedRow - overscan);
  const endIndex = Math.min(count, clampedRow + visibleRows + overscan);

  return {
    containerRef,
    onScroll,
    resetScroll,
    startIndex,
    endIndex,
    topSpacer: startIndex * rowHeight,
    bottomSpacer: (count - endIndex) * rowHeight,
  };
}

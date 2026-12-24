import { useCallback, useMemo, useRef, useState } from "react";

/** Reflect confirmed delete actions immediately while protecting against stale refreshes. */
export function useScanList<T extends { id: string }>(
  load: () => Promise<T[]>,
  remove: (id: string) => Promise<void>,
) {
  const [scans, setScans] = useState<T[]>([]);
  const [pending, setPending] = useState<Set<string>>(new Set());
  const pendingIds = useRef(new Set<string>());
  const deletedIds = useRef(new Set<string>());
  const refreshVersion = useRef(0);

  const refresh = useCallback(() => {
    const version = ++refreshVersion.current;
    load()
      .then((rows) => {
        if (version === refreshVersion.current) {
          setScans(rows.filter((scan) => !deletedIds.current.has(scan.id)));
        }
      })
      .catch(console.error);
  }, [load]);

  const deleteScan = useCallback(async (id: string) => {
    if (pendingIds.current.has(id)) return;

    pendingIds.current.add(id);
    setPending(new Set(pendingIds.current));

    try {
      await remove(id);
      deletedIds.current.add(id);
      setScans((rows) => rows.filter((scan) => scan.id !== id));
    } finally {
      // A new refresh invalidates responses that started before deletion.
      // On failure the original row remains in state and becomes visible again.
      refresh();
      pendingIds.current.delete(id);
      setPending(new Set(pendingIds.current));
    }
  }, [remove, refresh]);

  const visibleScans = useMemo(() => scans.filter((scan) => !pending.has(scan.id)), [scans, pending]);

  return {
    scans: visibleScans,
    pendingCount: pending.size,
    refresh,
    deleteScan,
  };
}

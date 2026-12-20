export interface ForegroundApp {
  identifier: string;
  name: string;
  pid: number;
  processName: string;
}

export interface DetectedApp extends ForegroundApp {
  lastSeen: number;
}

export interface DeviceHistory {
  batches: string[][];
  apps: DetectedApp[];
}

export type ConsoleHistory = Record<string, DeviceHistory>;

interface LogBatch {
  deviceId: string;
  lines: string[];
}

interface SavedApp extends DetectedApp {
  deviceId: string;
}

let database: Promise<IDBDatabase> | undefined;

function openHistory() {
  if (!database) {
    database = new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("iosdeob-iphone-logs", 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        db.createObjectStore("logs", { autoIncrement: true }).createIndex("deviceId", "deviceId");
        db.createObjectStore("apps", { keyPath: ["deviceId", "identifier"] });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }
  return database;
}

function readAll<T>(store: IDBObjectStore): Promise<T[]> {
  return new Promise((resolve, reject) => {
    const request = store.getAll();
    request.onsuccess = () => resolve(request.result as T[]);
    request.onerror = () => reject(request.error);
  });
}

export async function readConsoleHistory(): Promise<ConsoleHistory> {
  const db = await openHistory();
  const transaction = db.transaction(["logs", "apps"]);
  const [batches, apps] = await Promise.all([
    readAll<LogBatch>(transaction.objectStore("logs")),
    readAll<SavedApp>(transaction.objectStore("apps")),
  ]);
  const result: ConsoleHistory = {};
  for (const { deviceId, lines } of batches) {
    const history = result[deviceId] ??= { batches: [], apps: [] };
    history.batches.push(lines);
  }
  for (const { deviceId, ...app } of apps) {
    const history = result[deviceId] ??= { batches: [], apps: [] };
    history.apps.push(app);
  }
  for (const history of Object.values(result)) history.apps.sort((a, b) => b.lastSeen - a.lastSeen);
  return result;
}

async function write(store: string, update: (objectStore: IDBObjectStore) => void) {
  const db = await openHistory();
  return new Promise<void>((resolve, reject) => {
    const transaction = db.transaction(store, "readwrite");
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error);
    transaction.onerror = () => reject(transaction.error);
    update(transaction.objectStore(store));
  });
}

export function saveLogBatch(deviceId: string, lines: string[]) {
  return write("logs", store => store.add({ deviceId, lines }));
}

export function saveDetectedApp(deviceId: string, app: DetectedApp) {
  return write("apps", store => store.put({ deviceId, ...app }));
}

export function clearSavedLogs(deviceId: string) {
  return write("logs", store => {
    const request = store.index("deviceId").openCursor(IDBKeyRange.only(deviceId));
    request.onsuccess = () => {
      const cursor = request.result;
      if (cursor) {
        cursor.delete();
        cursor.continue();
      }
    };
  });
}

export function countLines(batches: string[][]) {
  return batches.reduce((count, batch) => count + batch.length, 0);
}

export function sliceLines(batches: string[][], start: number, end: number) {
  const lines: string[] = [];
  let offset = 0;
  for (const batch of batches) {
    const next = offset + batch.length;
    if (next > start && offset < end) {
      lines.push(...batch.slice(Math.max(0, start - offset), end - offset));
    }
    if (next >= end) break;
    offset = next;
  }
  return lines;
}

export function matchApp(app: ForegroundApp) {
  const terms = [app.identifier, app.processName, app.name]
    .filter(Boolean)
    .map(term => term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const identity = new RegExp(`(?:^|[^a-z0-9_.-])(?:${terms.join("|")})(?=$|[^a-z0-9_.-])`, "i");
  // A foreground event may identify a PID before Frida can read its executable.
  // Match process headers in this case to retain logs of instantly exiting apps.
  const processHeader = app.pid && !app.processName ? new RegExp(`\\[${app.pid}\\](?=\\s|:)`) : null;
  return (line: string) => identity.test(line) || !!processHeader?.test(line);
}

export function foregroundFromLog(line: string): ForegroundApp | null {
  // RunningBoard's UserInteractiveFocal role specifically identifies the app
  // occupying the foreground; ordinary background launches do not qualify.
  if (!/\brunningboardd(?:\([^)]*\))?(?:\[\d+\])?\s/i.test(line)) return null;
  const match = line.match(/Calculated state for app(?:lication)?<([\w.-]+)(?:[^>]*)>:(\d+): running-active \(role: UserInteractiveFocal\)/i);
  if (!match || !match[1].includes(".") || match[1] === "com.apple.springboard") return null;
  return { identifier: match[1], name: match[1], pid: Number(match[2]), processName: "" };
}

const DB_VERSION = 2;
const STORES = ['kv', 'opks', 'sessions', 'peers', 'messages'];

export async function openStore(username) {
  const db = await new Promise((resolve, reject) => {
    const req = indexedDB.open(`e2ee-chat-${username}`, DB_VERSION);
    req.onupgradeneeded = () => {
      for (const s of STORES) {
        if (!req.result.objectStoreNames.contains(s)) {
          req.result.createObjectStore(s, s === 'messages' ? { keyPath: 'id', autoIncrement: true } : undefined);
        }
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });

  const run = (store, mode, fn) =>
    new Promise((resolve, reject) => {
      const tx = db.transaction(store, mode);
      const r = fn(tx.objectStore(store));
      tx.oncomplete = () => resolve(r?.result);
      tx.onerror = () => reject(tx.error);
    });

  return {
    get: (store, key) => run(store, 'readonly', (s) => s.get(key)),
    put: (store, key, value) => run(store, 'readwrite', (s) => (store === 'messages' ? s.put(value) : s.put(value, key))),
    del: (store, key) => run(store, 'readwrite', (s) => s.delete(key)),
    all: (store) => run(store, 'readonly', (s) => s.getAll()),
    keys: (store) => run(store, 'readonly', (s) => s.getAllKeys()),
    close: () => db.close(),
  };
}

export async function hasAccount(username) {
  const dbs = (await indexedDB.databases?.()) || [];
  return dbs.some((d) => d.name === `e2ee-chat-${username}`);
}

export function deleteAccount(username) {
  return new Promise((resolve) => {
    const req = indexedDB.deleteDatabase(`e2ee-chat-${username}`);
    req.onsuccess = req.onerror = req.onblocked = () => resolve();
  });
}

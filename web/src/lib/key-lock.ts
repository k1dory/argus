import "server-only";

// Очередь по ключу внутри процесса: действия с одним ключом идут по одному, с разными —
// независимо. Карта — на globalThis: модуль могут загрузить несколько серверных бандлов
// одного процесса. Другие процессы и реплики web эта очередь не координирует.
const state = globalThis as typeof globalThis & { argusKeyLocks?: Map<string, Promise<void>> };
const locks = state.argusKeyLocks ??= new Map<string, Promise<void>>();

export async function withKeyLock<T>(key: string, run: () => Promise<T>): Promise<T> {
  const previous = locks.get(key);
  const { promise, resolve } = Promise.withResolvers<void>();
  locks.set(key, promise);
  try {
    await previous;
    return await run();
  } finally {
    resolve();
    if (locks.get(key) === promise) locks.delete(key);
  }
}

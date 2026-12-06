"use client";

import { useState } from "react";

/**
 * Черновик поля формы поверх применённого значения из URL.
 *
 * Пока применённое значение не менялось, поле показывает то, что набрал
 * человек (смена периода или страницы черновик не стирает). Как только
 * применённое значение стало другим (вкладка, чип, «сбросить», история
 * браузера), черновик заменяется им и база переносится на новое значение:
 * форма не отправит назад снятый или устаревший фильтр, а возврат URL к
 * прежнему значению не воскрешает старый черновик. Обновление базы — через
 * setState во время рендера (паттерн React «значение из прошлого рендера»).
 */
export function useDraft<T>(applied: T): [T, (next: T | ((cur: T) => T)) => void] {
  const [d, setD] = useState<{ base: T; value: T }>(() => ({ base: applied, value: applied }));
  const stale = !Object.is(d.base, applied);
  if (stale) setD({ base: applied, value: applied });
  const value = stale ? applied : d.value;
  const set = (next: T | ((cur: T) => T)) =>
    setD({ base: applied, value: typeof next === "function" ? (next as (cur: T) => T)(value) : next });
  return [value, set];
}

"use client";

import { useState } from "react";

/**
 * Черновик поля формы поверх применённого значения из URL.
 *
 * Пока применённое значение не менялось, поле показывает то, что набрал
 * человек (смена периода или страницы черновик не стирает). Как только
 * применённое значение стало другим (вкладка, чип, история браузера), поле
 * показывает его: форма не отправит назад устаревший фильтр. Без key-перемонтирования
 * и без setState во время рендера: значение выводится из пары {base, value}.
 */
export function useDraft<T>(applied: T): [T, (next: T | ((cur: T) => T)) => void] {
  const [d, setD] = useState<{ base: T; value: T }>(() => ({ base: applied, value: applied }));
  const value = Object.is(d.base, applied) ? d.value : applied;
  const set = (next: T | ((cur: T) => T)) =>
    setD({ base: applied, value: typeof next === "function" ? (next as (cur: T) => T)(value) : next });
  return [value, set];
}

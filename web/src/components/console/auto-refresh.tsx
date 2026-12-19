"use client";

import { useCallback, useEffect, useRef, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { Pause, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { refreshOnReturn, refreshOnTick } from "@/lib/shared/auto-refresh";

/**
 * Обновление серверных данных по таймеру: router.refresh перерисовывает RSC
 * без полной перезагрузки. Индикатор интервала и обратный отсчёт, пауза
 * кнопкой и автоматически в фоновой вкладке, положение прокрутки сохраняется.
 */
export function AutoRefresh({ seconds, label = "автообновление" }: { seconds: number; label?: string }) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [paused, setPaused] = useState(false);
  const [hidden, setHidden] = useState(false);
  const [left, setLeft] = useState(seconds);
  const scrollRef = useRef<number | null>(null);
  // Время последнего обновления и признак «ещё идёт» — для решений в обработчиках,
  // без перезапуска эффектов (pending в зависимостях дал бы второе обновление на том же нуле).
  const lastRef = useRef(0);
  const pendingRef = useRef(false);
  const valid = Number.isFinite(seconds) && seconds >= 5;
  const active = valid && !paused && !hidden;

  // Отсчёт от загрузки страницы: она сама и есть свежие данные.
  useEffect(() => {
    lastRef.current = Date.now();
  }, []);

  const refresh = useCallback(() => {
    lastRef.current = Date.now();
    scrollRef.current = window.scrollY;
    start(() => router.refresh());
  }, [router]);

  // После обновления возвращаем прокрутку туда, где была (DOM — внешняя система).
  useEffect(() => {
    pendingRef.current = pending;
    if (!pending && scrollRef.current != null) {
      const y = scrollRef.current;
      scrollRef.current = null;
      window.scrollTo({ top: y });
    }
  }, [pending]);

  // Фоновая вкладка — пауза; возврат во вкладку — обновить и начать отсчёт заново,
  // если с прошлого обновления прошёл полный интервал (иначе отсчёт продолжается).
  const pausedRef = useRef(paused);
  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);
  useEffect(() => {
    if (!valid) return;
    const onVis = () => {
      const h = document.visibilityState === "hidden";
      setHidden(h);
      if (!h && !pausedRef.current && refreshOnReturn(lastRef.current, Date.now(), seconds) && !pendingRef.current) {
        refresh();
        setLeft(seconds);
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, [valid, refresh, seconds]);

  // Обратный отсчёт: updater чистый, без побочных эффектов — в StrictMode
  // React вызывает его дважды. Обновление уходит отдельным эффектом при 0.
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => setLeft((v) => (v <= 0 ? seconds : v - 1)), 1000);
    return () => clearInterval(t);
  }, [active, seconds]);
  useEffect(() => {
    if (refreshOnTick(left, active, pendingRef.current)) refresh();
  }, [active, left, refresh]);

  if (!valid) return null;
  const state = paused ? "пауза" : hidden ? "фон · пауза" : pending ? "обновляю…" : `через ${left} с`;
  return (
    <div className="flex items-center gap-2 text-[12px] text-muted-foreground" role="status" aria-live="off">
      <span className={pending ? "ascii-spin" : undefined} aria-hidden />
      <span>
        {label} {seconds} с · {state}
      </span>
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        onClick={() => {
          setPaused((p) => !p);
          setLeft(seconds);
        }}
        aria-pressed={paused}
        aria-label={paused ? "Возобновить автообновление" : "Приостановить автообновление"}
        title={paused ? "Возобновить" : "Пауза"}
      >
        {paused ? <Play strokeWidth={1.5} /> : <Pause strokeWidth={1.5} />}
      </Button>
    </div>
  );
}

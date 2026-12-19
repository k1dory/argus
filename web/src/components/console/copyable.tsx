"use client";

import Link from "@/components/console/link";
import { Copy } from "lucide-react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";

/**
 * Значение-ссылка с копированием: клик по тексту — переход (href), клик по
 * иконке — в буфер + тост. Без href — копирование по клику на текст.
 */
export function Copyable({
  value,
  href,
  label,
  wrap = false,
  className,
  children,
}: {
  value: string;
  href?: string;
  /** Что сказать в тосте: «IP скопирован» */
  label?: string;
  /** Для карточек и таблиц, где важен полный идентификатор даже без наведения. */
  wrap?: boolean;
  className?: string;
  children?: React.ReactNode;
}) {
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      toast.success(`${label ?? "Значение"} скопировано`, { description: value });
    } catch {
      toast.error("Буфер обмена недоступен", { description: "Скопируйте вручную: " + value });
    }
  };
  const text = children ?? value;
  const overflow = wrap ? "min-w-0 whitespace-normal [overflow-wrap:anywhere]" : "truncate";
  return (
    <span translate="no" className={cn("group/copy inline-flex max-w-full items-center gap-1 font-mono", className)}>
      {href ? (
        <Link href={href} className={cn(overflow, "text-[var(--ring)] hover:underline")} title={value}>
          {text}
        </Link>
      ) : (
        <button type="button" onClick={copy} className={cn(overflow, "text-left hover:underline")} title={`Скопировать ${value}`}>
          {text}
        </button>
      )}
      <button
        type="button"
        onClick={copy}
        aria-label={`Скопировать ${label ? label.toLowerCase() + " " : ""}${value}`}
        className={cn("inline-flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground transition-opacity hover:bg-accent hover:text-foreground",
          href && "opacity-0 group-hover/copy:opacity-100 focus-visible:opacity-100 pointer-coarse:opacity-100")}
      >
        <Copy aria-hidden strokeWidth={1.5} className="size-3.5" />
      </button>
    </span>
  );
}

"use client";

import { tr } from "@/lib/i18n";
import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";

/** Команда или фрагмент настроек с кнопкой копирования. label — что это, для чтения с экрана. */
export function CodeBlock({ code, label }: { code: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Буфер недоступен (http без TLS) — текст можно выделить руками.
      toast.error(tr("Буфер обмена недоступен — выделите команду вручную"));
    }
  };
  return (
    <div className="c-well flex min-w-0 items-start gap-2 p-1 pl-3" translate="no">
      <pre className="min-w-0 flex-1 overflow-x-auto py-2 font-mono text-[12.5px] leading-[1.6] text-foreground" tabIndex={0} aria-label={label}>{code}</pre>
      <Button type="button" variant="ghost" size="icon-sm" onClick={copy} aria-label={tr("Скопировать: {0}", label)}>
        {copied ? <Check strokeWidth={1.5} /> : <Copy strokeWidth={1.5} />}
      </Button>
      {/* Смену значка чтение с экрана не замечает: о копировании говорит живая область. */}
      <span role="status" className="sr-only">{copied ? tr("Скопировано: {0}", label) : ""}</span>
    </div>
  );
}

"use client";

import NextLink from "next/link";
import { useState, type ComponentProps } from "react";
import { intentPrefetch } from "@/lib/shared/link-prefetch";

/**
 * Ссылка консоли: next/link с предзагрузкой по намерению (наведение, фокус,
 * касание), а не по попаданию в зону видимости. Почему — lib/shared/link-prefetch.
 * Подключается вместо next/link: `import Link from "@/components/console/link"`.
 */
export default function Link({ prefetch, onMouseEnter, onTouchStart, onFocus, ...props }: ComponentProps<typeof NextLink>) {
  const [intent, setIntent] = useState(false);
  return (
    <NextLink
      {...props}
      prefetch={intentPrefetch(prefetch, intent)}
      onMouseEnter={(e) => {
        setIntent(true);
        onMouseEnter?.(e);
      }}
      onTouchStart={(e) => {
        setIntent(true);
        onTouchStart?.(e);
      }}
      onFocus={(e) => {
        setIntent(true);
        onFocus?.(e);
      }}
    />
  );
}

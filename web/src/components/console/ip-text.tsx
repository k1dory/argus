import Link from "@/components/console/link";
import type { Element, ElementContent, Root } from "hast";
import { profileIp } from "@/lib/shared/ip-profile";

type Part = { text: string; href?: string };

// Проверяем целое слово, а не подстроку внутри имени, URL или маски сети.
// Канонизируем только адрес назначения. В тексте остаётся исходное написание.
function ipParts(text: string, startsWord = true, endsWord = true): Part[] {
  const parts: Part[] = [];
  let offset = 0;
  for (const word of text.matchAll(/```[\s\S]*?```|~~~[\s\S]*?~~~|`[^`]*`|\S+/gu)) {
    if ((!startsWord && word.index === 0) || (!endsWord && word.index + word[0].length === text.length)) continue;
    if (/[\/`%@#=\\]/.test(word[0]) || word[0].startsWith("~~~")) continue;
    for (const item of word[0].matchAll(/[^,;]+/g)) {
      const match = /^([([{«“„"']*)([\da-f:.]{2,46})[)\]}»”"'!?…]*\.?$/i.exec(item[0]);
      if (!match) continue;
      const raw = match[2].replace(/\.$/, "");
      const ip = profileIp(raw);
      if (!ip) continue;
      const start = word.index + item.index + match[1].length;
      if (start > offset) parts.push({ text: text.slice(offset, start) });
      parts.push({ text: raw, href: `/network?ip=${encodeURIComponent(ip)}` });
      offset = start + raw.length;
    }
  }
  if (offset < text.length) parts.push({ text: text.slice(offset) });
  return parts;
}

/** Комментарий к IP — обычный текст, без обработки разметки и загрузки карточек. */
export function IpText({ children }: { children: string }) {
  return ipParts(children).map(({ text, href }, i) => href
    ? <Link key={i} href={href} prefetch={false} className="text-[var(--ring)] underline underline-offset-2">{text}</Link>
    : text);
}

/** В досье работаем с текстовыми узлами после разбора Markdown. Ссылку и
 *  всё её содержимое (включая вложенное выделение), а также код пропускаем. */
export function rehypeIpLinks() {
  function visit(element: Element, startsWord = true, endsWord = true) {
    if (["a", "pre", "code"].includes(element.tagName)) return;
    element.children = element.children.flatMap((child, i, siblings): ElementContent[] => {
      // Граница выделения внутри имени или CIDR не является границей слова.
      const prev = siblings[i - 1], next = siblings[i + 1];
      const start = prev ? prev.type === "text" && /[\s,;([{«“„"']$/u.test(prev.value) : startsWord;
      const end = next ? next.type === "text" && /^[)\]}»”"'!?…]*\.?(?:[\s,;]|$)/u.test(next.value) : endsWord;
      if (child.type === "element") {
        if (["strong", "em", "del"].includes(child.tagName)) visit(child, start, end);
        else visit(child);
      }
      if (child.type !== "text") return [child];
      return ipParts(child.value, start, end).map(({ text, href }) => {
        const label = { type: "text" as const, value: text };
        return href ? { type: "element", tagName: "a", properties: { href }, children: [label] } : label;
      });
    });
  }
  return (tree: Root) => {
    for (const child of tree.children) if (child.type === "element") visit(child);
  };
}

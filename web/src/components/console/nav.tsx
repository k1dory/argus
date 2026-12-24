"use client";

import { tr } from "@/lib/i18n";
import Link from "@/components/console/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Bell,
  Bot,
  Bug,
  ChevronDown,
  Crosshair,
  LayoutDashboard,
  Menu,
  Network,
  Radio,
  ScrollText,
  Siren,
  ShieldCheck,
  Server,
  Settings,
  Wrench,
  Search,
  ListTree,
  Users,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuGroup,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

/** Подписи навигации = заголовки h1 страниц; metadata страниц берут их отсюда.
 *  wazuh — пункты необязательного модуля Wazuh: показываются, только когда
 *  модуль включён (флаг передаёт серверный layout). */
export const NAV_ITEMS = [
  { href: "/", label: tr("Обзор"), icon: Activity },
  { href: "/incidents", label: tr("Инциденты"), icon: Siren },
  { href: "/events", label: tr("Журнал"), icon: ListTree },
  { href: "/network", label: tr("IP и сервисы"), icon: Network },
  { href: "/actors", label: tr("Субъекты"), icon: Users },
  { href: "/search", label: tr("Поиск"), icon: Search },
  { href: "/dashboards", label: tr("Дашборды"), icon: LayoutDashboard },
  { href: "/wazuh/alerts", label: tr("Алерты Wazuh"), icon: Bell, wazuh: true },
  { href: "/wazuh/vulnerabilities", label: tr("Уязвимости"), icon: Bug, wazuh: true },
  { href: "/wazuh/mitre", label: "MITRE ATT&CK", icon: Crosshair, wazuh: true },
  { href: "/sources", label: tr("Источники"), icon: Radio },
  { href: "/rules", label: tr("Правила корреляции"), icon: ScrollText },
  { href: "/mcp", label: "MCP", icon: Bot },
  { href: "/wazuh/policies", label: tr("Политики"), icon: ShieldCheck, wazuh: true },
  { href: "/wazuh/agents", label: tr("Агенты Wazuh"), icon: Server, wazuh: true },
  { href: "/wazuh/manage", label: tr("Управление Wazuh"), icon: Wrench, wazuh: true },
  { href: "/settings", label: tr("Настройки"), icon: Settings },
] as const;

export type NavHref = (typeof NAV_ITEMS)[number]["href"];
type NavItem = (typeof NAV_ITEMS)[number];

export function navLabel(href: NavHref): string {
  return NAV_ITEMS.find((i) => i.href === href)?.label ?? "";
}

/** Пункты навигации для установки: без модуля Wazuh его разделов нет. */
export function navItems(wazuh: boolean): readonly NavItem[] {
  return wazuh ? NAV_ITEMS : NAV_ITEMS.filter((i) => !("wazuh" in i && i.wazuh));
}

function isActive(href: string, pathname: string): boolean {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(href + "/");
}

export function ConsoleNav({ wazuh = false, identity }: { wazuh?: boolean; identity?: string }) {
  const pathname = usePathname();
  const items = navItems(wazuh);
  const current = items.find((i) => isActive(i.href, pathname));
  return (
    <>
      {/* Широкий экран: полная линейка разделов */}
      <nav className="hidden w-full flex-wrap items-center gap-x-4 gap-y-2 lg:order-last lg:flex" aria-label={tr("Разделы консоли")}>
        {items.map(({ href, label }) => {
          const active = isActive(href, pathname);
          return (
            <Link
              key={href}
              href={href}
              aria-current={active ? "page" : undefined}
              className={cn(
                "-mb-px flex min-h-9 items-center gap-1.5 border-b-2 text-[13px] transition-colors",
                active
                  ? "border-[var(--ring)] font-medium text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground"
              )}
            >
              {label}
            </Link>
          );
        })}
      </nav>

      {/* Узкий экран: компактное меню с текущим разделом в кнопке */}
      <nav className="col-start-2 row-start-1 min-w-0 w-full sm:order-last lg:hidden" aria-label={tr("Разделы консоли")}>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="secondary" size="lg" className="min-h-11 w-full justify-between gap-2 sm:min-h-12"
              aria-label={tr("{0} · открыть меню разделов", current?.label ?? tr("Разделы"))}>
              <Menu data-icon="inline-start" strokeWidth={1.5} aria-hidden />
              <span className="truncate">{current?.label ?? tr("Разделы")}</span>
              <ChevronDown data-icon="inline-end" strokeWidth={1.5} aria-hidden className="max-[360px]:hidden" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="w-[var(--radix-dropdown-menu-trigger-width)] min-w-56">
            <DropdownMenuGroup>
              {identity && <>
                <DropdownMenuLabel className="text-xs text-muted-foreground [overflow-wrap:anywhere]">{identity}</DropdownMenuLabel>
                <DropdownMenuSeparator />
              </>}
              {items.map(({ href, label, icon: Icon }) => {
                const active = isActive(href, pathname);
                return (
                  <DropdownMenuItem key={href} asChild className={active ? "text-[var(--ring)]" : undefined}>
                    <Link href={href} aria-current={active ? "page" : undefined} className="flex min-h-10 items-center gap-2 text-[13px]">
                      <Icon strokeWidth={1.5} className="h-3.5 w-3.5" aria-hidden />
                      {label}
                    </Link>
                  </DropdownMenuItem>
                );
              })}
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </nav>
    </>
  );
}

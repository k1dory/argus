/* eslint-disable @typescript-eslint/no-require-imports -- deterministic hooks before component import */
import Module from "node:module";
import assert from "node:assert/strict";
import test from "node:test";
import type React from "react";
import type { DashboardSpec } from "../src/lib/shared/dashboard-spec";

const react = require(require.resolve("react").replace(/index\.js$/, "cjs/react.development.js")) as typeof import("react");
const cache = (Module as unknown as { _cache: Record<string, Module> })._cache;
function inject(id: string, exports: object) {
  const name = require.resolve(id);
  const replacement = new Module(name);
  replacement.filename = name;
  replacement.loaded = true;
  replacement.exports = exports;
  cache[name] = replacement;
}

type Effect = {
  deps: readonly unknown[];
  run: () => void | (() => void);
  cleanup?: () => void;
};
const slots: unknown[] = [];
const committed = new Map<number, Effect>();
let effects = new Map<number, Effect>();
let cursor = 0;
let again = false;
let pending = false;
let reply: { error: string | null; ok?: boolean } = { error: null };
let sent = "";
let previewSearch = new URLSearchParams();
let previewRequest: FormData | null = null;
const navigations: (string | number)[] = [];
const router = { push: (href: string) => navigations.push(href) };

inject("react", {
  ...react,
  useId: () => "fixture",
  useState: (initial: unknown) => {
    const i = cursor++;
    if (!(i in slots)) slots[i] = typeof initial === "function" ? initial() : initial;
    return [slots[i], (next: unknown) => {
      const value = typeof next === "function" ? next(slots[i]) : next;
      if (!Object.is(value, slots[i])) { slots[i] = value; again = true; }
    }];
  },
  useRef: (initial: unknown) => {
    const i = cursor++;
    if (!(i in slots)) slots[i] = { current: initial };
    return slots[i];
  },
  useCallback: (fn: unknown) => fn,
  useEffect: (run: Effect["run"], deps: readonly unknown[]) => {
    const i = cursor++;
    const previous = committed.get(i);
    if (!previous || deps.some((value, j) => !Object.is(value, previous.deps[j]))) {
      effects.set(i, { run, deps });
    }
  },
  useActionState: () => [reply, (fd: FormData) => {
    sent = String(fd.get("spec"));
    pending = true;
  }, pending],
  useTransition: () => [false, (work: () => void) => work()],
});
inject("next/navigation", {
  useRouter: () => router,
  useSearchParams: () => previewSearch,
});
inject("../src/lib/dashboard-actions", {
  saveDashboardAction() {},
  async previewPanelAction(_prev: unknown, fd: FormData) {
    previewRequest = fd;
    return { data: null, error: null };
  },
});
inject("sonner", { toast: Object.assign(() => {}, { success() {}, error() {} }) });
const { DashboardEditor } = require("../src/components/console/dashboard-editor") as typeof import("../src/components/console/dashboard-editor");

type Props = {
  children?: React.ReactNode; id?: string; name?: string; value?: string;
  ref?: { current: unknown };
  action?: (fd: FormData) => void;
  onClick?: () => void;
  onChange?: (event: { target: { value: string } }) => void;
};
type Element = React.ReactElement<Props>;
function nodes(node: React.ReactNode): Element[] {
  return react.Children.toArray(node).flatMap((child) =>
    react.isValidElement<Props>(child) ? [child, ...nodes(child.props.children)] : []);
}
const initial: DashboardSpec = {
  id: "fixture", title: "Original",
  panels: [{ id: "p1", title: "Panel", type: "table", sql: "SELECT 1", w: 12, h: 8 }],
};
let tree: React.ReactNode;
function render() {
  let attempts = 0;
  do {
    assert.ok(++attempts < 10, "render settles");
    cursor = 0;
    again = false;
    effects = new Map();
    tree = DashboardEditor({ initial });
  } while (again);
  for (const [i, effect] of effects) {
    committed.get(i)?.cleanup?.();
    const cleanup = effect.run();
    committed.set(i, { ...effect, cleanup: typeof cleanup === "function" ? cleanup : undefined });
  }
}
function find(predicate: (element: Element) => boolean): Element {
  const result = nodes(tree).find(predicate);
  assert.ok(result, "control exists");
  return result;
}

test("PR127: save-and-leave must retain edits made while saving", (t) => {
  const win = Object.assign(new EventTarget(), {
    location: { href: "https://fixture.invalid/dashboards/fixture/edit" },
    history: { state: {}, pushState() {}, go: (delta: number) => navigations.push(delta) },
  });
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const oldDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "window", { configurable: true, value: win });
  Object.defineProperty(globalThis, "document", { configurable: true, value: new EventTarget() });
  t.after(() => {
    for (const effect of committed.values()) effect.cleanup?.();
    for (const [name, descriptor] of [["window", oldWindow], ["document", oldDocument]] as const) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else Reflect.deleteProperty(globalThis, name);
    }
  });

  render();
  find((e) => e.props.id === "fixture-title").props.onChange!({ target: { value: "Draft" } });
  render();
  const form = find((e) => e.type === "form");
  form.props.ref!.current = { requestSubmit() {
    const fd = new FormData();
    for (const e of nodes(tree)) {
      if (e.type === "input" && e.props.name) fd.set(e.props.name, e.props.value ?? "");
    }
    find((e) => e.type === "form").props.action!(fd);
  } };
  win.dispatchEvent(new Event("popstate"));
  render();
  find((e) => e.props.children === "Сохранить и уйти").props.onClick!();
  render();
  assert.equal(JSON.parse(sent).panels[0].sql, "SELECT 1");

  find((e) => e.props.id === "fixture-p1-sql").props.onChange!({ target: { value: "SELECT 2" } });
  render();
  reply = { error: null, ok: true };
  pending = false;
  render();

  assert.deepEqual(navigations, [], "only the old snapshot was saved; the new SQL must remain in the editor");
  assert.equal(JSON.parse(find((e) => e.props.name === "spec").props.value!).panels[0].sql, "SELECT 2");
});

test("PR127: Back after a clean state must not bypass the next dirty guard", (t) => {
  slots.length = 0;
  committed.clear();
  pending = false;
  reply = { error: null };
  navigations.length = 0;

  const list = "https://fixture.invalid/dashboards";
  const edit = "https://fixture.invalid/dashboards/fixture/edit";
  const location = new URL(edit);
  const win = new EventTarget();
  const entries = [list, edit];
  let index = 1;
  const history = {
    state: { __NA: true },
    pushState(_state: unknown, _title: string, url?: string | URL | null) {
      entries.splice(++index);
      entries.push(new URL(url ?? location.href, location.href).href);
      location.href = entries[index];
    },
    replaceState(_state: unknown, _title: string, url?: string | URL | null) {
      entries[index] = new URL(url ?? location.href, location.href).href;
      location.href = entries[index];
    },
    go(delta: number) {
      const next = index + delta;
      if (next < 0 || next >= entries.length) return;
      index = next;
      // Browsers update location BEFORE dispatching popstate.
      location.href = entries[index];
      win.dispatchEvent(Object.assign(new Event("popstate"), { state: this.state }));
    },
  };
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const oldDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "window", {
    configurable: true, value: Object.assign(win, { location, history }),
  });
  Object.defineProperty(globalThis, "document", {
    configurable: true, value: new EventTarget(),
  });
  t.after(() => {
    for (const effect of committed.values()) effect.cleanup?.();
    for (const [name, descriptor] of [["window", oldWindow], ["document", oldDocument]] as const) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else Reflect.deleteProperty(globalThis, name);
    }
  });

  render();
  find((e) => e.props.id === "fixture-title").props.onChange!({ target: { value: "Draft" } });
  render();
  // Undo the edit: dirty becomes false, just as after a successful save.
  find((e) => e.props.id === "fixture-title").props.onChange!({ target: { value: initial.title } });
  render();
  history.go(-1);

  // Removing the extra history entry when clean is also a valid fix.
  if (location.href === list) return;
  assert.equal(location.href, edit);

  find((e) => e.props.id === "fixture-p1-sql").props.onChange!({ target: { value: "SELECT 2" } });
  render();
  history.go(-1);
  render();
  assert.equal(location.href, edit, "dirty editor must remain active until the user confirms leaving");
  assert.equal(JSON.parse(find((e) => e.props.name === "spec").props.value!).panels[0].sql, "SELECT 2");
});

test("PR127: Back in a clean editor leaves at once; dirty → clean → dirty is still guarded", (t) => {
  slots.length = 0;
  committed.clear();
  pending = false;
  reply = { error: null };
  navigations.length = 0;

  const list = "https://fixture.invalid/dashboards";
  const edit = "https://fixture.invalid/dashboards/fixture/edit";
  const location = new URL(edit);
  const win = new EventTarget();
  const entries = [list, edit];
  let index = 1;
  const history = {
    state: { __NA: true },
    pushState(_state: unknown, _title: string, url?: string | URL | null) {
      entries.splice(++index);
      entries.push(new URL(url ?? location.href, location.href).href);
      location.href = entries[index];
    },
    replaceState(_state: unknown, _title: string, url?: string | URL | null) {
      entries[index] = new URL(url ?? location.href, location.href).href;
      location.href = entries[index];
    },
    go(delta: number) {
      const next = index + delta;
      if (next < 0 || next >= entries.length) return;
      index = next;
      // Browsers update location BEFORE dispatching popstate.
      location.href = entries[index];
      win.dispatchEvent(Object.assign(new Event("popstate"), { state: this.state }));
    },
  };
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const oldDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "window", {
    configurable: true, value: Object.assign(win, { location, history }),
  });
  Object.defineProperty(globalThis, "document", {
    configurable: true, value: new EventTarget(),
  });
  t.after(() => {
    for (const effect of committed.values()) effect.cleanup?.();
    for (const [name, descriptor] of [["window", oldWindow], ["document", oldDocument]] as const) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else Reflect.deleteProperty(globalThis, name);
    }
  });

  render();
  // dirty → clean (без «Назад») → снова dirty: ловушка одна, «Назад» открывает диалог.
  find((e) => e.props.id === "fixture-title").props.onChange!({ target: { value: "Draft" } });
  render();
  find((e) => e.props.id === "fixture-title").props.onChange!({ target: { value: initial.title } });
  render();
  find((e) => e.props.id === "fixture-p1-sql").props.onChange!({ target: { value: "SELECT 3" } });
  render();
  assert.equal(entries.length, 3, "одна ловушка на весь сеанс правок");
  history.go(-1);
  render();
  assert.equal(location.href, edit, "dirty: остаёмся в редакторе");
  assert.ok(find((e) => e.props.children === "Уйти без сохранения"), "диалог открыт");
  assert.equal(JSON.parse(find((e) => e.props.name === "spec").props.value!).panels[0].sql, "SELECT 3");

  // Вернули как было — чистый «Назад» уходит сразу, без лишнего нажатия.
  find((e) => e.props.id === "fixture-p1-sql").props.onChange!({ target: { value: "SELECT 1" } });
  render();
  history.go(-1);
  assert.equal(location.href, list);
});

test("PR127: SQL preview retains the exact dashboard interval", async (t) => {
  slots.length = 0;
  committed.clear();
  effects = new Map();
  cursor = 0;
  pending = false;
  reply = { error: null };
  previewRequest = null;
  const from = "2026-11-27T08:00";
  const to = "2026-11-27T12:00";
  previewSearch = new URLSearchParams({ from, to });
  t.after(() => { previewSearch = new URLSearchParams(); });

  // Build the editor and invoke its preview control using the existing hook mock.
  // No effects are committed, so this test does not need window/document.
  tree = DashboardEditor({ initial });
  const found = nodes(tree).find((e) =>
    typeof e.type === "function" && e.type.name === "PreviewButton");
  assert.ok(found);
  const preview: Element = found;
  const component = preview.type as (p: typeof preview.props) => React.ReactNode;
  const button = nodes(component(preview.props)).find((e) => e.props.onClick);
  assert.ok(button?.props.onClick);
  await button.props.onClick();

  const request = previewRequest as FormData | null;
  assert.ok(request);
  assert.equal(request.get("from"), from, "preview must use the board's start");
  assert.equal(request.get("to"), to, "preview must use the board's end");
});

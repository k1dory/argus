import { test } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { Primitive } from "@radix-ui/react-primitive";
import { RangeFilters } from "../src/components/console/range-filters";
import { AlertsExtraFields } from "../src/components/console/alerts-filters";
import { html } from "./_render";

test("PR133: pointerdown не открывает селект агента при pending", (t) => {
  let pending = false;
  const writes: unknown[] = [];
  const originalUseState = React.useState;
  t.mock.method(React, "useTransition",
    (): ReturnType<typeof React.useTransition> => [pending, () => undefined]);
  t.mock.method(React, "useState", ((initial: unknown) => {
    const [value] = originalUseState(initial);
    return [value, (next: unknown) => { writes.push(next); }];
  }) as typeof React.useState);

  type Props = React.ComponentPropsWithoutRef<"button">;
  const button = Primitive.button as unknown as {
    render: (props: Props, ref: React.ForwardedRef<HTMLButtonElement>) => React.ReactNode;
  };
  const renderButton = button.render;
  const handlers: React.PointerEventHandler<HTMLButtonElement>[] = [];
  // Перехватываем настоящий обработчик Radix, не заменяя его реализацию.
  t.mock.method(button, "render", (props: Props, ref: React.ForwardedRef<HTMLButtonElement>) => {
    if (props.id === "alerts-agent" && props.onPointerDown) {
      handlers.push(props.onPointerDown);
    }
    return renderButton(props, ref);
  });

  for (const state of [false, true]) {
    pending = state;
    handlers.length = 0;
    html(React.createElement(RangeFilters, {
      extraKeys: ["q", "agent"],
      extra: React.createElement(AlertsExtraFields, { agents: ["web-01", "db-01"] }),
    }), "/wazuh/alerts", "q=ssh&agent=web-01");
    assert.equal(handlers.length, 1);
    writes.length = 0;

    // disabled fieldset не подавляет pointerdown. Для resetTypeahead нужен
    // только clearTimeout; DOM и сеть для вызова обработчика не требуются.
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, "window");
    Object.defineProperty(globalThis, "window", {
      configurable: true, value: { clearTimeout },
    });
    try {
      handlers[0]({
        button: 0, ctrlKey: false, pointerType: "mouse", pointerId: 1,
        pageX: 0, pageY: 0, defaultPrevented: false,
        target: { hasPointerCapture: () => false },
        preventDefault() {},
      } as unknown as React.PointerEvent<HTMLButtonElement>);
    } finally {
      if (descriptor) Object.defineProperty(globalThis, "window", descriptor);
      else Reflect.deleteProperty(globalThis, "window");
    }
    assert.equal(writes.includes(true), !pending,
      pending ? "селект не должен переходить в open=true" : "контроль: селект открывается");
  }
});

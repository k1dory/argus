// Какие адреса проходят через proxy: маршрут записи вывода агента — нет, иначе Next
// копит его тело до 10 МБ раньше, чем сработает предел 128 КБ в самом маршруте.
import "next/dist/server/node-environment-baseline"; // глобальный AsyncLocalStorage, как в сервере Next
import { test } from "node:test";
import assert from "node:assert/strict";
import { config } from "../src/proxy";

test("proxy: запись вывода агента идёт мимо, остальные адреса покрыты", async () => {
  const { unstable_doesMiddlewareMatch: matches } = await import("next/experimental/testing/server");
  const covered = (url: string) => matches({ config, url });
  assert.equal(covered("/api/incidents/INC-7/triage"), false);
  for (const url of ["/", "/login", "/incidents/INC-7", "/api/incidents/INC-7", "/api/incidents/INC-7/markdown", "/api/incidents/trial",
    "/api/incidents/INC-7/triage/x", "/incidents/INC-7/triage", "/api/auth/oidc/callback"]) assert.equal(covered(url), true, url);
});

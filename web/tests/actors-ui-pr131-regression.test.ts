import { test } from "node:test";
import assert from "node:assert/strict";
import { sightingTitle } from "../src/lib/shared/actors-ui";

test("PR131: HTTP через NetBird reverse proxy не является VPN-подключением", () => {
  for (const fails of [0, 1]) {
    const title = sightingTitle({
      source: "proxy.netbird", action: "proxy.access",
      where: "gateway.example.test", events: 1, fails,
    });
    assert.doesNotMatch(title, /VPN/, title);
    assert.match(title, /gateway\.example\.test/);
  }
});

test("PR131: настоящие подключения к VPN по-прежнему подписаны как VPN", () => {
  assert.equal(sightingTitle({ source: "vpn.netbird", action: "vpn.connect", where: "" }), "Подключение к VPN");
  assert.equal(sightingTitle({ source: "vpn.netbird", action: "peer.connected", where: "", events: 2, fails: 2 }), "Неудачное подключение к VPN");
  assert.equal(sightingTitle({ source: "netbird", action: "session.open", where: "gw" }), "Подключение к VPN на gw");
  assert.equal(sightingTitle({ source: "proxy.netbird", action: "proxy.access", where: "gw", events: 1, fails: 1 }), "Отказ в HTTP-запросе на gw");
});

test("PR131: аудит NetBird не изображается подключением к VPN", () => {
  // Такое действие принимает collector: clock_skew_forwarder_regression_test.go.
  const title = sightingTitle({
    source: "vpn.netbird", action: "vpn.audit.peer.added",
    where: "vpn-fixture", events: 1, fails: 0,
  });
  assert.doesNotMatch(title, /подключени/iu);
  assert.match(title, /peer\.added|добав/iu);
});

package io.aegis.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.aegis.config.ConfigLoader;
import io.aegis.policy.AegisConfig;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@link AegisServer#reload}: what a new configuration changes, and what a refused one leaves alone. */
class ReloadEndToEndTest {

    @TempDir
    Path dir;

    /** The configuration {@code config} would start with, as a parsed object. */
    private static AegisConfig parsed(TestProxy.Config config) {
        return ConfigLoader.parse(config.yaml());
    }

    /** A config pinned to {@code port}, so a reload that keeps the listener unchanged is possible. */
    private TestProxy.Config config(int listenerPort, int... backendPorts) {
        return TestProxy.config(dir).listenerPort(listenerPort).backends(backendPorts);
    }

    /** One request on its own connection. */
    private static RawClient.Response get(TestProxy proxy, String path, String... headerLines) throws Exception {
        try (RawClient client = new RawClient(proxy.port())) {
            return client.get(path, headerLines);
        }
    }

    private static int freePort() throws Exception {
        try (java.net.ServerSocket socket = new java.net.ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    @Test
    void aReloadSwitchesBackendsFirewallAndRuleModesWithoutDroppingTheListener() throws Exception {
        int port = freePort();
        try (ScriptedBackend first = ScriptedBackend.answering("first");
                ScriptedBackend second = ScriptedBackend.answering("second");
                TestProxy proxy = config(port, first.port()).start()) {
            assertThat(get(proxy, "/").text()).isEqualTo("first");
            assertThat(get(proxy, "/?q=union+select").status()).isEqualTo(403);

            proxy.server().reload(parsed(config(port, second.port())
                    .firewall("rate_limit:\n  enabled: false\ndeny: [127.0.0.9]\n")
                    .route("rules:\n  - sid: 1000001\n    mode: disabled\n")));

            assertThat(proxy.port()).isEqualTo(port);
            assertThat(get(proxy, "/").text()).isEqualTo("second");
            assertThat(get(proxy, "/?q=union+select").status()).as("rule disabled").isEqualTo(200);
            assertThat(get(proxy, "/", "X-Forwarded-For: 127.0.0.9").status())
                    .as("newly denied client").isEqualTo(403);
            assertThat(proxy.awaitEvent("reload", e -> true).get("routes").get(0).asText()).isEqualTo("web");
            assertThat(proxy.admin("/metrics")).contains("aegis_reloads_total{result=\"succeeded\"} 1");
        }
    }

    @Test
    void aRefusedReloadLeavesTheRunningConfigurationInForce() throws Exception {
        int port = freePort();
        try (ScriptedBackend backend = ScriptedBackend.answering("running");
                TestProxy proxy = config(port, backend.port()).start()) {
            AegisServer server = proxy.server();

            assertThatThrownBy(() -> server.reload(parsed(config(port, backend.port()).listener("idle_timeout: 5s"))))
                    .isInstanceOf(ReloadException.class).hasMessageContaining("only on restart: listener");
            String missingRules = config(port, backend.port()).yaml()
                    .replace(TestProxy.TEST_RULES.toString(), dir.resolve("missing.rules").toString());
            assertThatThrownBy(() -> server.reload(ConfigLoader.parse(missingRules)))
                    .isInstanceOf(ReloadException.class).hasMessageContaining("missing.rules");
            assertThatThrownBy(() -> server.reload(() -> parsed(config(port, backend.port()).route("connect_timeout: soon\n"))))
                    .isInstanceOf(ReloadException.class).hasMessageContaining("connect_timeout");

            assertThat(get(proxy, "/").text()).isEqualTo("running");
            assertThat(proxy.events("reload_failed")).hasSize(3);
            assertThat(proxy.events("reload")).isEmpty();
            assertThat(proxy.admin("/metrics")).contains("aegis_reloads_total{result=\"refused\"} 3");
        }
    }

    @Test
    void aRequestInFlightFinishesOnTheRouteThatAdmittedIt() throws Exception {
        int port = freePort();
        CountDownLatch release = new CountDownLatch(1);
        ScriptedBackend.Behavior gated = (request, socket) -> {
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            ScriptedBackend.answer(200, "old").respond(request, socket);
        };
        try (ScriptedBackend old = ScriptedBackend.start(gated);
                ScriptedBackend fresh = ScriptedBackend.answering("new");
                TestProxy proxy = config(port, old.port()).start()) {
            CompletableFuture<RawClient.Response> inFlight = CompletableFuture.supplyAsync(() -> {
                try {
                    return get(proxy, "/slow");
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            Await.until("the old backend to receive the request", () -> !old.requests().isEmpty());

            proxy.server().reload(parsed(config(port, fresh.port())));
            assertThat(get(proxy, "/").text()).isEqualTo("new");
            release.countDown();

            assertThat(inFlight.get(10, TimeUnit.SECONDS).text()).isEqualTo("old");
        }
    }

    @Test
    void theReplacedRouteClosesItsIdleBackendConnections() throws Exception {
        int port = freePort();
        try (ScriptedBackend old = ScriptedBackend.answering("old");
                ScriptedBackend fresh = ScriptedBackend.answering("new");
                TestProxy proxy = config(port, old.port()).start()) {
            get(proxy, "/");
            assertThat(old.openConnections()).as("kept alive in the pool").isEqualTo(1);

            proxy.server().reload(parsed(config(port, fresh.port())));

            Await.until("the retired pool to close its connection", () -> old.openConnections() == 0);
        }
    }

    @Test
    void reloadsRacingEachOtherAndTrafficLeaveOneConsistentConfiguration() throws Exception {
        int port = freePort();
        try (ScriptedBackend a = ScriptedBackend.answering("a");
                ScriptedBackend b = ScriptedBackend.answering("b");
                TestProxy proxy = config(port, a.port()).start()) {
            AegisConfig toA = parsed(config(port, a.port()));
            AegisConfig toB = parsed(config(port, b.port()));
            List<CompletableFuture<Void>> reloads = new java.util.ArrayList<>();
            for (int i = 0; i < 8; i++) {
                AegisConfig next = i % 2 == 0 ? toB : toA;
                reloads.add(CompletableFuture.runAsync(() -> proxy.server().reload(next)));
            }
            for (int i = 0; i < 40; i++) {
                assertThat(get(proxy, "/").text()).isIn("a", "b");
            }
            CompletableFuture.allOf(reloads.toArray(CompletableFuture[]::new)).get(30, TimeUnit.SECONDS);
            assertThat(proxy.events("reload")).hasSize(8);
        }
    }
}

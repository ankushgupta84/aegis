package io.aegis.proxy;

import io.aegis.firewall.Firewall;
import io.aegis.http.ClientIpResolver;
import io.aegis.lb.LoadBalancer;
import io.aegis.observe.Event;
import io.aegis.policy.AegisConfig;
import io.aegis.policy.RoutePolicy;
import io.aegis.rules.RuleSet;
import io.aegis.tls.UpstreamTlsContexts;
import io.aegis.waf.RuleEngine;
import io.aegis.waf.ThreadCpuClock;
import io.aegis.waf.Waf;
import io.netty.handler.ssl.SslContext;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Everything built from the configuration that decides what happens to a request: rule sets and
 * their engine, the firewall, and the routes with their WAFs, balancers and backend connections.
 * A reload builds a new one and swaps it in whole; the listener, the threads, the log and the
 * certificates outlive it.
 */
record Pipeline(List<RuleSet> ruleSets, RuleEngine engine, Firewall firewall, Routes routes, Screening screening) {

    /**
     * Compiles the rule sets, resolves backends and loads upstream TLS material.
     *
     * @param ruleSets the configuration's rule files, already read: startup reads them before it
     *                 opens anything, so a missing file leaves nothing behind
     * @throws StartupException if a backend host cannot be resolved
     * @throws RuntimeException for any other failure, such as a bad upstream certificate
     */
    static Pipeline build(AegisConfig config, List<RuleSet> ruleSets, Transport transport, Telemetry telemetry,
            ThreadCpuClock inspectionClock) {
        RuleEngine engine = RuleEngine.compile(ruleSets);
        Firewall firewall = new Firewall(config.firewall(), System::nanoTime);
        Routes routes = buildRoutes(config, engine, transport, telemetry, inspectionClock);
        Screening screening = new Screening(new ClientIpResolver(config.clientIp()), firewall, routes, telemetry);
        return new Pipeline(List.copyOf(ruleSets), engine, firewall, routes, screening);
    }

    /** Stops pooling backend connections; requests already admitted to these routes still finish. */
    void retire() {
        routes.all().forEach(route -> route.upstream().retire());
    }

    private static Routes buildRoutes(AegisConfig config, RuleEngine engine, Transport transport, Telemetry telemetry,
            ThreadCpuClock inspectionClock) {
        List<Route> routes = new ArrayList<>();
        for (RoutePolicy policy : config.routes()) {
            Waf waf = new Waf(engine, policy.waf(), inspectionClock, error -> telemetry.events().write(
                    Event.of("engine_error")
                            .with("route", policy.name())
                            .with("exception", error.getClass().getName())
                            .with("message", error.getMessage())));
            LoadBalancer balancer = new LoadBalancer(policy.upstream().backends(), policy.upstream().health(), System::nanoTime);
            Optional<SslContext> tls = policy.upstream().tls().enabled()
                    ? Optional.of(UpstreamTlsContexts.clientContext(policy.upstream().tls()))
                    : Optional.empty();
            routes.add(new Route(policy, waf, balancer, new UpstreamClient(transport, policy.upstream(), tls)));
        }
        return new Routes(routes);
    }
}

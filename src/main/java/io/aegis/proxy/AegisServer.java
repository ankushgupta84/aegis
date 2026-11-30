package io.aegis.proxy;

import io.aegis.observe.Event;
import io.aegis.observe.EventLog;
import io.aegis.observe.Metrics;
import io.aegis.observe.Redactor;
import io.aegis.policy.AegisConfig;
import io.aegis.rules.RuleSet;
import io.aegis.rules.RuleStatus;
import io.aegis.tls.CertificateEvent;
import io.aegis.tls.ServerTls;
import io.aegis.waf.ThreadCpuClock;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import java.net.InetSocketAddress;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * The composition root: builds every part from a validated configuration, binds the listeners,
 * and owns their lifecycle. Used by {@code aegis run} and by end-to-end tests.
 *
 * <p>Startup is all or nothing. Parts are opened in dependency order and each one that opens
 * registers how to close it; if any step fails, everything already open is closed in reverse
 * order and the failure propagates, so Aegis never runs half-configured.
 */
public final class AegisServer implements AutoCloseable {

    private static final int SERIES_CAP_PER_METRIC = 10_000;
    private static final int BACKLOG = 1024;
    private static final long SHUTDOWN_TIMEOUT_SECONDS = 5;

    private AegisConfig config; // guarded by this; replaced by reload
    private final LivePipeline pipeline;
    private final Transport transport;
    private final Telemetry telemetry;
    private final ThreadCpuClock inspectionClock;
    private final EventLog events;
    private final Drain drain;
    private final Channel listener;
    private final EventLoopGroup workers;
    private final InspectionPool inspection;
    private final Optional<AdminServer> admin;
    private final Optional<ServerTls> serverTls;
    private final AtomicBoolean closed = new AtomicBoolean();

    private AegisServer(AegisConfig config, LivePipeline pipeline, Transport transport, Telemetry telemetry,
            ThreadCpuClock inspectionClock, Drain drain, Channel listener, EventLoopGroup workers,
            InspectionPool inspection, Optional<AdminServer> admin, Optional<ServerTls> serverTls) {
        this.config = config;
        this.pipeline = pipeline;
        this.transport = transport;
        this.telemetry = telemetry;
        this.inspectionClock = inspectionClock;
        this.events = telemetry.events();
        this.drain = drain;
        this.listener = listener;
        this.workers = workers;
        this.inspection = inspection;
        this.admin = admin;
        this.serverTls = serverTls;
    }

    /**
     * Starts serving. The ports in the configuration may be 0; {@link #port()} and
     * {@link #adminPort()} report the ones actually bound.
     *
     * @throws StartupException if a rule file cannot be read, a backend host cannot be resolved, or a port cannot be bound
     * @throws RuntimeException for any other failure to open a part, such as a bad certificate
     */
    public static AegisServer start(AegisConfig config) {
        Deque<Runnable> undo = new ArrayDeque<>();
        try {
            return open(config, undo);
        } catch (Throwable failure) {
            while (!undo.isEmpty()) {
                try {
                    undo.pop().run();
                } catch (RuntimeException closing) {
                    failure.addSuppressed(closing);
                }
            }
            throw failure;
        }
    }

    private static AegisServer open(AegisConfig config, Deque<Runnable> undo) {
        List<RuleSet> ruleSets = RuleSetLoader.load(config.ruleSets());
        EventLog events = new EventLog(config.log(), List.of(), Clock.systemUTC());
        undo.push(events::close);
        Metrics rawMetrics = new Metrics(SERIES_CAP_PER_METRIC);
        ProxyMetrics metrics = new ProxyMetrics(rawMetrics);
        Telemetry telemetry = new Telemetry(events, metrics, new Redactor(config.log()));
        Transport transport = Transport.best();
        ThreadCpuClock inspectionClock = inspectionClock();
        LivePipeline pipeline = new LivePipeline(Pipeline.build(config, ruleSets, transport, telemetry, inspectionClock));
        metrics.registerGauges(() -> pipeline.current().firewall().trackedClients(),
                () -> pipeline.current().engine().ruleCount(), events);
        pipeline.current().ruleSets().forEach(set -> reportRuleSet(set, telemetry));

        Optional<ServerTls> serverTls = config.listener().tls()
                ? Optional.of(ServerTls.open(config.tlsHosts(), event -> reportCertificate(event, telemetry)))
                : Optional.empty();
        serverTls.ifPresent(tls -> undo.push(tls::close));

        Drain drain = new Drain();
        InspectionPool inspection = InspectionPool.start(Runtime.getRuntime().availableProcessors());
        undo.push(inspection::close);
        EventLoopGroup workers = transport.newGroup(Runtime.getRuntime().availableProcessors());
        undo.push(() -> workers.shutdownGracefully(0, SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS).syncUninterruptibly());
        Channel listener = bind(config, workers, transport,
                new ClientChannelInitializer(config.listener(), serverTls, pipeline::screen, inspection, telemetry, drain));
        undo.push(() -> listener.close().syncUninterruptibly());

        Optional<AdminServer> admin = config.admin().enabled()
                ? Optional.of(AdminServer.start(config.admin(), rawMetrics, transport))
                : Optional.empty();
        admin.ifPresent(a -> undo.push(a::close));

        AegisServer server = new AegisServer(config, pipeline, transport, telemetry, inspectionClock, drain, listener,
                workers, inspection, admin, serverTls);
        events.write(Event.of("startup")
                .with("profile", config.profile())
                .with("port", server.port())
                .with("admin_port", admin.isPresent() ? server.adminPort() : null)
                .with("tls", config.listener().tls())
                .with("routes", pipeline.current().routes().all().stream().map(Route::name).toList())
                .with("rules", pipeline.current().engine().ruleCount()));
        return server;
    }

    /** Netty rethrows a bind failure as a checked exception without declaring it; turn it into a startup failure. */
    private static Channel bind(AegisConfig config, EventLoopGroup workers, Transport transport,
            ClientChannelInitializer initializer) {
        try {
            return new ServerBootstrap()
                    .group(workers)
                    .channel(transport.serverChannel())
                    .option(ChannelOption.SO_BACKLOG, BACKLOG)
                    .childOption(ChannelOption.TCP_NODELAY, true)
                    .childHandler(initializer)
                    .bind(config.listener().bindAddress(), config.listener().port())
                    .syncUninterruptibly()
                    .channel();
        } catch (Exception e) {
            throw new StartupException("Cannot listen on " + config.listener().bindAddress() + ":"
                    + config.listener().port() + ": " + e.getMessage(), e);
        }
    }

    /** The inspection budget counts the request's own CPU time, so a GC pause cannot exhaust it. */
    private static ThreadCpuClock inspectionClock() {
        try {
            return ThreadCpuClock.create();
        } catch (IllegalStateException e) {
            throw new StartupException(e.getMessage(), e);
        }
    }

    private static void reportRuleSet(RuleSet set, Telemetry telemetry) {
        telemetry.metrics().ruleSetLoaded(set);
        telemetry.events().write(ruleSetEvent(set));
    }

    private static Event ruleSetEvent(RuleSet set) {
        return Event.of("rule_set_loaded")
                .with("rule_set", set.name())
                .with("active", set.count(RuleStatus.ACTIVE))
                .with("not_applicable", set.count(RuleStatus.NOT_APPLICABLE))
                .with("unsupported", set.count(RuleStatus.UNSUPPORTED));
    }

    private static void reportCertificate(CertificateEvent event, Telemetry telemetry) {
        telemetry.metrics().certificate(event);
        telemetry.events().write(Event.of("certificate")
                .with("hostname", event.hostname())
                .with("kind", event.kind().name().toLowerCase(Locale.ROOT))
                .with("detail", event.detail()));
    }

    /**
     * Puts a new configuration in force without dropping a connection: rule sets, the firewall,
     * client IP trust, and routes with their WAF policy and backends. The new pipeline is built in
     * full before it replaces the old one, so a bad rule file or an unresolvable backend leaves
     * the running configuration untouched. Requests admitted before the swap finish on the old
     * routes. Rate-limit buckets and backend health start afresh.
     *
     * <p>The listener, admin endpoint, log settings and certificate hosts are bound to sockets,
     * files and watchers opened at startup; a reload that changes any of them is refused whole,
     * rather than applied in part.
     *
     * @throws ReloadException with the reason, when the reload is refused
     */
    public void reload(AegisConfig next) {
        reload(() -> next);
    }

    /**
     * As {@link #reload(AegisConfig)}, reading the configuration with {@code load}; a configuration
     * error is a refused reload like any other.
     */
    public synchronized void reload(Supplier<AegisConfig> load) {
        try {
            if (closed.get()) {
                throw new ReloadException("Aegis is shutting down", null);
            }
            AegisConfig next;
            try {
                next = load.get();
            } catch (RuntimeException e) {
                throw new ReloadException(e.getMessage(), e);
            }
            List<String> restartOnly = restartOnlyChanges(config, next);
            if (!restartOnly.isEmpty()) {
                throw new ReloadException("these settings take effect only on restart: " + String.join(", ", restartOnly), null);
            }
            Pipeline built;
            try {
                built = Pipeline.build(next, RuleSetLoader.load(next.ruleSets()), transport, telemetry, inspectionClock);
            } catch (RuntimeException e) {
                throw new ReloadException(e.getMessage(), e);
            }
            Pipeline replaced = pipeline.swap(built);
            config = next;
            replaced.retire();
            // Events only: aegis_rules_loaded_total counts startup; aegis_rules_in_force follows reloads.
            built.ruleSets().forEach(set -> events.write(ruleSetEvent(set)));
            telemetry.metrics().reloaded(true);
            events.write(Event.of("reload")
                    .with("profile", next.profile())
                    .with("routes", built.routes().all().stream().map(Route::name).toList())
                    .with("rules", built.engine().ruleCount()));
        } catch (ReloadException refused) {
            telemetry.metrics().reloaded(false);
            events.write(Event.of("reload_failed").with("reason", refused.getMessage()));
            throw refused;
        }
    }

    private static List<String> restartOnlyChanges(AegisConfig running, AegisConfig next) {
        List<String> changed = new ArrayList<>();
        if (!running.listener().equals(next.listener())) {
            changed.add("listener");
        }
        if (!running.admin().equals(next.admin())) {
            changed.add("admin");
        }
        if (!running.log().equals(next.log())) {
            changed.add("log");
        }
        if (!running.tlsHosts().equals(next.tlsHosts())) {
            changed.add("tls");
        }
        return changed;
    }

    /** The port the proxy listens on. */
    public int port() {
        return ((InetSocketAddress) listener.localAddress()).getPort();
    }

    /** The port of the admin listener. @throws IllegalStateException if the admin listener is disabled */
    public int adminPort() {
        return admin.orElseThrow(() -> new IllegalStateException("The admin listener is disabled (admin.enabled: false)")).port();
    }

    /**
     * Stops accepting, lets requests in flight finish for up to {@code listener.drain_timeout}, then
     * closes everything. Safe to call more than once.
     */
    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        listener.close().syncUninterruptibly();
        drain.begin();
        int unfinished = drain.awaitIdle(config.listener().drainTimeout());
        events.write(Event.of("shutdown").with("requests_cut_off", unfinished));
        inspection.close(SHUTDOWN_TIMEOUT_SECONDS);
        workers.shutdownGracefully(0, SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS).syncUninterruptibly();
        admin.ifPresent(AdminServer::close);
        serverTls.ifPresent(ServerTls::close);
        events.close();
    }
}

package io.aegis;

import io.aegis.config.ConfigException;
import io.aegis.config.ConfigExplainer;
import io.aegis.config.ConfigLoader;
import io.aegis.policy.AegisConfig;
import io.aegis.proxy.AegisServer;
import io.aegis.proxy.ConfigCheck;
import io.aegis.proxy.ReloadException;
import io.aegis.proxy.StartupException;
import java.nio.file.Path;
import sun.misc.Signal;

/** Command line entry point: {@code run}, {@code explain}, and {@code check}. The logic lives in {@code io.aegis.proxy}. */
public final class Aegis {

    private static final String USAGE = "Usage: aegis run|explain|check <config.yaml>";
    private static final int USAGE_OR_CONFIG_ERROR = 2;
    private static final int STARTUP_FAILURE = 1;

    private Aegis() {
    }

    public static void main(String[] args) throws InterruptedException {
        if (args.length != 2 || !(args[0].equals("run") || args[0].equals("explain") || args[0].equals("check"))) {
            System.err.println(USAGE);
            System.exit(USAGE_OR_CONFIG_ERROR);
        }
        Path file = Path.of(args[1]);
        try {
            switch (args[0]) {
                case "explain" -> System.out.print(ConfigExplainer.explain(file));
                case "check" -> System.out.print(ConfigCheck.report(ConfigLoader.load(file)));
                default -> run(file, ConfigLoader.load(file));
            }
        } catch (ConfigException e) {
            System.err.println(e.getMessage());
            System.exit(USAGE_OR_CONFIG_ERROR);
        } catch (StartupException e) {
            System.err.println("Cannot start: " + e.getMessage());
            System.exit(STARTUP_FAILURE);
        }
    }

    /**
     * Serves until SIGTERM or SIGINT, then drains and exits 0 (the JVM would otherwise exit 143).
     * SIGHUP reads the file again and reloads it; see {@link AegisServer#reload(AegisConfig)}.
     */
    private static void run(Path file, AegisConfig config) throws InterruptedException {
        AegisServer server = AegisServer.start(config);
        // The JVM would treat SIGHUP as a request to exit; handling it replaces that.
        Signal.handle(new Signal("HUP"), signal -> reload(server, file));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.close();
            Runtime.getRuntime().halt(0);
        }, "aegis-shutdown"));
        System.out.println("aegis listening on port " + server.port());
        Thread.currentThread().join();
    }

    /** The outcome is also logged as a {@code reload} or {@code reload_failed} event. */
    private static void reload(AegisServer server, Path file) {
        try {
            server.reload(() -> ConfigLoader.load(file));
            System.out.println("aegis reloaded " + file);
        } catch (ReloadException e) {
            System.err.println("Reload refused, configuration unchanged: " + e.getMessage());
        }
    }
}

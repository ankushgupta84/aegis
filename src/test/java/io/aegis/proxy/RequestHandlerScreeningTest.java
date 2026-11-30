package io.aegis.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.aegis.observe.EventLog;
import io.aegis.observe.Metrics;
import io.aegis.observe.Redactor;
import io.aegis.policy.LogSettings;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.http.DefaultFullHttpRequest;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpVersion;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.BiFunction;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * How a connection behaves while its request is screened on another thread. The inspection
 * executor is driven by hand on the test thread, so every interleaving is chosen, not hoped for.
 */
class RequestHandlerScreeningTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir
    Path dir;

    private final ManualExecutor executor = new ManualExecutor();
    private final Drain drain = new Drain();
    private EventLog events;
    private final List<FullHttpRequest> sent = new ArrayList<>();

    @AfterEach
    void closeLog() {
        if (events != null) {
            events.close();
        }
    }

    private EmbeddedChannel channel(BiFunction<FullHttpRequest, RequestRecord, Screening.Result> screening) {
        events = new EventLog(new LogSettings(dir, 1_000_000, 1, List.of()), List.of(), Clock.systemUTC());
        Telemetry telemetry = new Telemetry(events, new ProxyMetrics(new Metrics(100)),
                new Redactor(new LogSettings(dir, 1_000_000, 1, List.of())));
        return new EmbeddedChannel(new RequestHandler(screening, new InspectionPool(executor), telemetry, drain, false));
    }

    private FullHttpRequest request(String path) {
        FullHttpRequest request = new DefaultFullHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, path, Unpooled.buffer(0));
        request.headers().set("Host", "example.test");
        sent.add(request);
        return request;
    }

    private List<JsonNode> requestEvents() throws IOException {
        events.flush();
        List<JsonNode> found = new ArrayList<>();
        Path log = dir.resolve("aegis.log");
        if (!Files.exists(log)) {
            return found;
        }
        for (String line : Files.readAllLines(log)) {
            JsonNode event = JSON.readTree(line);
            if (event.get("type").asText().equals("request")) {
                found.add(event);
            }
        }
        return found;
    }

    @Test
    void screeningRunsOnTheInspectionExecutorNotTheEventLoop() {
        EmbeddedChannel channel = channel((request, record) -> new Screening.Refused(Refusal.noRoute()));

        channel.writeInbound(request("/"));

        assertThat((Object) channel.readOutbound()).as("nothing answered before screening ran").isNull();
        executor.runAll();
        channel.runPendingTasks();
        FullHttpResponse response = channel.readOutbound();
        assertThat(response.status().code()).isEqualTo(404);
        response.release();
    }

    @Test
    void aClientThatDisconnectsDuringScreeningIsLoggedOnceAsAbortedAndItsRequestReleased() throws Exception {
        EmbeddedChannel channel = channel((request, record) -> new Screening.Refused(Refusal.wafBlocked()));
        channel.writeInbound(request("/slow"));

        channel.close();
        assertThat(requestEvents()).as("not ended while the pool thread still holds the request").isEmpty();
        executor.runAll();
        channel.runPendingTasks();

        List<JsonNode> logged = requestEvents();
        assertThat(logged).hasSize(1);
        assertThat(logged.getFirst().get("decision").asText()).isEqualTo("client_aborted");
        assertThat(sent.getFirst().refCnt()).isZero();
        assertThat((Object) channel.readOutbound()).isNull();
        assertThat(drain.awaitIdle(Duration.ZERO)).isZero();
    }

    @Test
    void aFullQueueIsRefusedAtOnceWith503Overloaded() throws Exception {
        executor.full = true;
        EmbeddedChannel channel = channel((request, record) -> {
            throw new AssertionError("screening must not run");
        });

        channel.writeInbound(request("/"));

        FullHttpResponse response = channel.readOutbound();
        assertThat(response.status().code()).isEqualTo(503);
        response.release();
        assertThat(requestEvents().getFirst().get("decision").asText()).isEqualTo("overloaded");
    }

    @Test
    void pipelinedRequestsAreScreenedOneAtATimeAndAnsweredInOrder() {
        EmbeddedChannel channel = channel((request, record) -> new Screening.Refused(
                request.uri().equals("/first") ? Refusal.noRoute() : Refusal.wafBlocked()));

        channel.writeInbound(request("/first"), request("/second"));
        assertThat(executor.pending()).as("the second waits for the first").isEqualTo(1);
        executor.runAll();
        channel.runPendingTasks();
        executor.runAll();
        channel.runPendingTasks();

        FullHttpResponse first = channel.readOutbound();
        FullHttpResponse second = channel.readOutbound();
        assertThat(first.status().code()).isEqualTo(404);
        assertThat(second.status().code()).isEqualTo(403);
        first.release();
        second.release();
    }

    @Test
    void screeningThatThrowsIsAnswered500AndLogged() throws Exception {
        EmbeddedChannel channel = channel((request, record) -> {
            throw new IllegalStateException("bug");
        });

        channel.writeInbound(request("/"));
        executor.runAll();
        channel.runPendingTasks();

        FullHttpResponse response = channel.readOutbound();
        assertThat(response.status().code()).isEqualTo(500);
        response.release();
        assertThat(requestEvents().getFirst().get("decision").asText()).isEqualTo("internal_error");
    }

    /** Queues tasks until the test runs them, on the test thread. */
    private static final class ManualExecutor implements Executor {
        private final Deque<Runnable> tasks = new ArrayDeque<>();
        boolean full;

        @Override
        public void execute(Runnable task) {
            if (full) {
                throw new RejectedExecutionException("full");
            }
            tasks.add(task);
        }

        int pending() {
            return tasks.size();
        }

        void runAll() {
            Runnable task;
            while ((task = tasks.poll()) != null) {
                task.run();
            }
        }
    }
}

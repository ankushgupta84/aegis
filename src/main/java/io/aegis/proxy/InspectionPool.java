package io.aegis.proxy;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The threads that screen requests, so the event loops do only I/O.
 *
 * <p>Why a separate pool: screening a 64 KB body takes milliseconds of CPU. On an event loop that
 * time stalls every other connection the loop serves, upstream connections included; in the kill
 * test it put 5 to 8 ms of queueing on requests that needed none.
 *
 * <p>The queue is bounded. When it is full the request is refused with 503 ({@code overloaded})
 * rather than left to wait without limit: a queue that only grows turns overload into timeouts for
 * everyone.
 */
final class InspectionPool implements AutoCloseable {

    /** Requests waiting for a thread. At about 1 ms each across all cores, a full queue is well under a second of work. */
    static final int QUEUE_CAPACITY = 4_096;

    private final Executor executor;

    /** Tests pass an executor they drive by hand; {@code execute} throws {@link RejectedExecutionException} when full. */
    InspectionPool(Executor executor) {
        this.executor = executor;
    }

    static InspectionPool start(int threads) {
        return start(threads, QUEUE_CAPACITY);
    }

    static InspectionPool start(int threads, int queueCapacity) {
        AtomicInteger count = new AtomicInteger();
        ThreadFactory factory = task -> {
            Thread thread = new Thread(task, "aegis-inspect-" + count.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
        return new InspectionPool(new ThreadPoolExecutor(threads, threads, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(queueCapacity), factory, new ThreadPoolExecutor.AbortPolicy()));
    }

    /** Runs {@code task} on a pool thread; false, without running it, when the queue is full or the pool is closed. */
    boolean submit(Runnable task) {
        try {
            executor.execute(task);
            return true;
        } catch (RejectedExecutionException e) {
            return false;
        }
    }

    /** Lets queued screening finish, for at most {@code seconds}. */
    void close(long seconds) {
        if (!(executor instanceof ExecutorService service)) {
            return;
        }
        service.shutdown();
        try {
            service.awaitTermination(seconds, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    @Override
    public void close() {
        close(5);
    }
}

package io.aegis.waf;

import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.util.function.LongSupplier;

/**
 * The CPU time, in nanoseconds, that the calling thread has consumed: the clock the inspection
 * budget runs on.
 *
 * <p>Why CPU time and not wall time: the budget exists to bound the work one request can force.
 * Wall time also counts garbage-collection pauses and preemption by other threads, which the
 * request did not cause; under load a single 5 ms pause pushed every inspection in progress past
 * its deadline and blocked benign requests. A stopped thread consumes no CPU, so this clock does
 * not advance during a pause.
 *
 * <p>Readings are comparable only on the thread that took them. Inspection runs start to finish on
 * one thread, so a deadline taken at its start is valid throughout.
 *
 * <p>Cost: about 140 ns a read on Linux, against about 11 ns for {@link System#nanoTime()}. The
 * engine reads the clock between rules and between occurrences, never per byte.
 */
public final class ThreadCpuClock implements LongSupplier {

    private final ThreadMXBean threads;

    private ThreadCpuClock(ThreadMXBean threads) {
        this.threads = threads;
    }

    /**
     * Returns the clock, enabling CPU-time measurement if the JVM has it off.
     *
     * @throws IllegalStateException if this JVM cannot measure a thread's CPU time; there is no
     *                               fallback, because a wall-clock budget would block benign traffic
     */
    public static ThreadCpuClock create() {
        ThreadMXBean threads = ManagementFactory.getThreadMXBean();
        if (!threads.isCurrentThreadCpuTimeSupported()) {
            throw new IllegalStateException(
                    "this JVM cannot measure thread CPU time, which the inspection budget requires");
        }
        if (!threads.isThreadCpuTimeEnabled()) {
            threads.setThreadCpuTimeEnabled(true);
        }
        return new ThreadCpuClock(threads);
    }

    @Override
    public long getAsLong() {
        return threads.getCurrentThreadCpuTime();
    }
}

package io.aegis.waf;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class ThreadCpuClockTest {

    private final ThreadCpuClock clock = ThreadCpuClock.create();

    @Test
    void doesNotAdvanceWhileTheThreadIsStopped() throws InterruptedException {
        long before = clock.getAsLong();
        Thread.sleep(50);
        long stoppedFor = clock.getAsLong() - before;

        // A wall clock would have moved 50 ms. Allow the few CPU microseconds that entering and
        // leaving the sleep cost.
        assertThat(stoppedFor).isLessThan(TimeUnit.MILLISECONDS.toNanos(5));
    }

    @Test
    void advancesWhileTheThreadWorks() {
        long before = clock.getAsLong();
        long sink = 0;
        long wallStart = System.nanoTime();
        while (System.nanoTime() - wallStart < TimeUnit.MILLISECONDS.toNanos(20)) {
            sink += sink * 31 + 7;
        }
        long worked = clock.getAsLong() - before;

        assertThat(worked).isGreaterThan(TimeUnit.MILLISECONDS.toNanos(5));
        assertThat(sink).isNotEqualTo(1);
    }

    @Test
    void readingsBelongToTheCallingThread() throws InterruptedException {
        long[] otherThreadReading = new long[1];
        Thread busy = new Thread(() -> {
            long wallStart = System.nanoTime();
            long sink = 0;
            while (System.nanoTime() - wallStart < TimeUnit.MILLISECONDS.toNanos(30)) {
                sink += sink * 31 + 7;
            }
            otherThreadReading[0] = clock.getAsLong() + (sink == 1 ? 1 : 0);
        });
        long before = clock.getAsLong();
        busy.start();
        busy.join();
        long mine = clock.getAsLong() - before;

        // The other thread burned 30 ms of CPU; this one waited.
        assertThat(otherThreadReading[0]).isGreaterThan(TimeUnit.MILLISECONDS.toNanos(10));
        assertThat(mine).isLessThan(TimeUnit.MILLISECONDS.toNanos(5));
    }
}

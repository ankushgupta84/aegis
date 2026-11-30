package io.aegis.proxy;

import io.netty.handler.codec.http.FullHttpRequest;

/**
 * The pipeline in force. Each request reads it once, when screening starts, and keeps what it got:
 * a request admitted before a reload is forwarded on the route that admitted it, so no request
 * ever mixes two configurations.
 */
final class LivePipeline {

    private volatile Pipeline current;

    LivePipeline(Pipeline initial) {
        this.current = initial;
    }

    Pipeline current() {
        return current;
    }

    Screening.Result screen(FullHttpRequest request, RequestRecord record) {
        return current.screening().screen(request, record);
    }

    /** Puts {@code next} in force and returns the pipeline it replaced. */
    Pipeline swap(Pipeline next) {
        Pipeline previous = current;
        current = next;
        return previous;
    }
}

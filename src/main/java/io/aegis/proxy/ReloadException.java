package io.aegis.proxy;

/** A reload was refused; the configuration in force is unchanged. The message says why. */
public final class ReloadException extends RuntimeException {

    ReloadException(String message, Throwable cause) {
        super(message, cause);
    }
}

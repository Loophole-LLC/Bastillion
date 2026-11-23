/**
 * Copyright (C) 2013 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.task;

import jakarta.websocket.Session;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * SentOutputTask streams terminal output for as long as its socket is open. It must also stop
 * when the socket's login is no longer valid: a revoked or expired user
 * whose client sends nothing would otherwise keep receiving output, e.g. from a running tail -f.
 */
class SentOutputTaskTest {

    // A Bastillion session id with no output registered, so the loop only does its auth checks.
    private static final Long SESSION_ID = 4242L;

    @Test
    void stopsStreamingAsSoonAsAuthorizationIsLost() {
        Session wsSession = mock(Session.class);
        when(wsSession.isOpen()).thenReturn(true);
        AtomicInteger checks = new AtomicInteger();

        SentOutputTask task = new SentOutputTask(SESSION_ID, wsSession, null, () -> {
            checks.incrementAndGet();
            return true; // closeIfNoLongerAuthenticated closed the socket
        }, 0);

        assertTimeoutPreemptively(Duration.ofSeconds(5), task::run);
        assertEquals(1, checks.get());
    }

    @Test
    void keepsRecheckingWhileAuthorizationIsStillValid() {
        Session wsSession = mock(Session.class);
        when(wsSession.isOpen()).thenReturn(true);
        AtomicInteger checks = new AtomicInteger();

        SentOutputTask task = new SentOutputTask(SESSION_ID, wsSession, null,
                () -> checks.incrementAndGet() >= 3, 0);

        assertTimeoutPreemptively(Duration.ofSeconds(5), task::run);
        assertEquals(3, checks.get());
    }

    @Test
    void checksAuthorizationImmediatelyRatherThanAfterTheFirstInterval() {
        Session wsSession = mock(Session.class);
        when(wsSession.isOpen()).thenReturn(true);

        SentOutputTask task = new SentOutputTask(SESSION_ID, wsSession, null, () -> true,
                SentOutputTask.AUTH_CHECK_INTERVAL_MS);

        assertTimeoutPreemptively(Duration.ofSeconds(2), task::run);
    }
}

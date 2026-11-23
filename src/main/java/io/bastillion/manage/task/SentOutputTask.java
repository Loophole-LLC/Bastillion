/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.task;

import com.google.gson.Gson;
import io.bastillion.manage.model.SessionOutput;
import io.bastillion.manage.model.User;
import io.bastillion.manage.util.DBUtils;
import io.bastillion.manage.util.SessionOutputUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.websocket.Session;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * class to send output to web socket client
 */
public class SentOutputTask implements Runnable {

    private static final Logger log = LoggerFactory.getLogger(SentOutputTask.class);

    /**
     * How often the socket's authorization is re-checked while it is streaming output, so a
     * revoked or expired login stops receiving output even if its client sends nothing.
     */
    static final long AUTH_CHECK_INTERVAL_MS = 10_000;

    Session session;
    Long sessionId;
    User user;
    BooleanSupplier closeIfNoLongerAuthenticated;
    final long authCheckIntervalMs;

    /**
     * @param closeIfNoLongerAuthenticated re-checks the socket's authorization, closing it and
     *                                     returning true if it is no longer valid
     */
    public SentOutputTask(Long sessionId, Session session, User user, BooleanSupplier closeIfNoLongerAuthenticated) {
        this(sessionId, session, user, closeIfNoLongerAuthenticated, AUTH_CHECK_INTERVAL_MS);
    }

    SentOutputTask(Long sessionId, Session session, User user, BooleanSupplier closeIfNoLongerAuthenticated,
                   long authCheckIntervalMs) {
        this.authCheckIntervalMs = authCheckIntervalMs;
        this.sessionId = sessionId;
        this.session = session;
        this.user = user;
        this.closeIfNoLongerAuthenticated = closeIfNoLongerAuthenticated;
    }

    public void run() {
        Gson gson = new Gson();
        // Check once up front rather than waiting a full interval after the socket opens.
        long lastAuthCheck = Long.MIN_VALUE / 2;
        while (session.isOpen()) {
            long now = System.currentTimeMillis();
            if (now - lastAuthCheck >= authCheckIntervalMs) {
                lastAuthCheck = now;
                if (closeIfNoLongerAuthenticated.getAsBoolean()) {
                    break;
                }
            }
            try {
                if (SessionOutputUtil.hasPendingOutput(sessionId)) {
                    try (Connection con = DBUtils.getConn()) {
                        List<SessionOutput> outputList = SessionOutputUtil.getOutput(con, sessionId, user);
                        if (!outputList.isEmpty()) {
                            String json = gson.toJson(outputList);
                            this.session.getBasicRemote().sendText(json);
                        }
                    }
                }
            } catch (SQLException | GeneralSecurityException | IOException ex) {
                log.error(ex.toString(), ex);
            }

            try {
                Thread.sleep(25);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
}

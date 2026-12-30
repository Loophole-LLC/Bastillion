package io.bastillion.manage.socket;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;
import io.bastillion.common.util.AppConfig;
import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.control.SecureShellKtrl;
import io.bastillion.manage.db.UserDB;
import io.bastillion.manage.model.SchSession;
import io.bastillion.manage.model.UserSchSessions;
import io.bastillion.manage.task.SentOutputTask;
import io.bastillion.manage.util.SessionOutputUtil;
import io.bastillion.manage.util.TerminalAccessUtil;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.http.HttpSession;
import jakarta.websocket.*;
import jakarta.websocket.server.ServerEndpoint;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * class to run commands and start thread to send web socket terminal output
 */
@ServerEndpoint(value = "/admin/terms.ws", configurator = GetHttpSessionConfigurator.class)
@SuppressWarnings("unchecked")
public class SecureShellWS {

    private static final Logger log = LoggerFactory.getLogger(SecureShellWS.class);

    private HttpSession httpSession = null;
    private Session session = null;
    private Long sessionId = null;

    @OnOpen
    public void onOpen(Session session, EndpointConfig config) {

        if (this.httpSession == null) {
            this.httpSession = (HttpSession) config.getUserProperties().get(HttpSession.class.getName());
        }

        // The servlet container does not run AuthFilter (mapped to /admin/*) against the
        // WebSocket upgrade request for this endpoint, so this connection would otherwise be
        // reachable with no session at all - explicitly require the same valid, non-expired
        // admin auth that AuthFilter enforces for the rest of /admin/* before doing anything
        // else, rather than relying on a downstream NPE (e.g. UserDB.getUser(null)) to
        // incidentally kill unauthenticated connections.
        if (!isAuthenticated()) {
            try {
                session.close(new CloseReason(CloseReason.CloseCodes.VIOLATED_POLICY, "Not authenticated"));
            } catch (IOException ex) {
                log.error(ex.toString(), ex);
            }
            return;
        }

        // CSRFFilter never sees the upgrade request either. Refuse a socket opened by any page
        // other than Bastillion's own, before sessionId is set: onClose tears down every
        // terminal of that session, so a refused socket must not know which one it is.
        if (!Boolean.TRUE.equals(config.getUserProperties().get(GetHttpSessionConfigurator.CSRF_VALID))) {
            try {
                session.close(new CloseReason(CloseReason.CloseCodes.VIOLATED_POLICY, "Invalid CSRF token"));
            } catch (IOException ex) {
                log.error(ex.toString(), ex);
            }
            return;
        }

        //set websocket timeout
        if (StringUtils.isNotEmpty(AppConfig.getProperty("websocketTimeout"))) {
            session.setMaxIdleTimeout(Long.parseLong(AppConfig.getProperty("websocketTimeout")) * 60000);
        } else {
            session.setMaxIdleTimeout(0);
        }

        Runnable run = null;
        try {
            this.sessionId = AuthUtil.getSessionId(httpSession);
            this.session = session;

            run = new SentOutputTask(sessionId, session, UserDB.getUser(AuthUtil.getUserId(httpSession)),
                    this::closeIfNoLongerAuthenticated);
            Thread thread = new Thread(run);
            thread.start();
        } catch (GeneralSecurityException | SQLException ex) {
            log.error(ex.toString(), ex);
        }

    }

    /**
     * Applies AuthFilter's check (valid, non-expired admin auth token) since that filter is
     * never invoked for this endpoint's WebSocket upgrade request. Deliberately does not
     * extend the session timeout the way AuthFilter does - a terminal left open should not
     * keep the session alive on its own.
     * <p>
     * An IllegalStateException means the HttpSession was invalidated (logout, container expiry),
     * which is just as unauthenticated as a missing token.
     */
    private boolean isAuthenticated() {
        try {
            // A session still on the default password, or one that must enroll in OTP, is held
            // to that page by AuthFilter; refuse it here too, since that filter never sees
            // this endpoint.
            return AuthUtil.authenticatedUserType(httpSession) != null
                    && !AuthUtil.isPasswordChangeRequired(httpSession)
                    && !AuthUtil.isOtpEnrollmentRequired(httpSession);
        } catch (IllegalStateException ex) {
            return false;
        } catch (GeneralSecurityException | SQLException | java.text.ParseException ex) {
            log.error(ex.toString(), ex);
            return false;
        }
    }

    /**
     * Re-applies the onOpen auth check to an already open terminal socket. Authorization can be
     * lost after the socket opened - the user is deleted or their token is replaced, the session
     * times out, or they log out - and nothing else closes the socket when that happens. If the
     * check fails, closes the WebSocket and tears down its SSH channels immediately (not just
     * via the container's later onClose callback, so a close that fails or is delayed still
     * leaves no live channel behind).
     *
     * @return true if the socket was closed because it is no longer authenticated
     */
    public boolean closeIfNoLongerAuthenticated() {
        if (isAuthenticated()) {
            return false;
        }
        try {
            if (session != null && session.isOpen()) {
                session.close(new CloseReason(CloseReason.CloseCodes.VIOLATED_POLICY, "Session expired or revoked"));
            }
        } catch (IOException | IllegalStateException ex) {
            log.error(ex.toString(), ex);
        } finally {
            onClose();
        }
        return true;
    }


    @OnMessage
    public void onMessage(String message) {

        if (!session.isOpen() || StringUtils.isEmpty(message)) {
            return;
        }

        // Authorization is re-checked on every message, heartbeats included, so a socket whose
        // login was revoked, timed out or logged out can't send another keystroke - and an idle
        // but still-heartbeating terminal is closed within one heartbeat interval.
        if (closeIfNoLongerAuthenticated()) {
            return;
        }

        // A still-valid login can lose systems: a Manager can take the user out of a profile,
        // or the profile's systems away. Close those terminals before this message reaches
        // any of them; on a heartbeat this bounds an idle terminal to one heartbeat interval.
        try {
            TerminalAccessUtil.closeUnentitledTerminals(sessionId);
        } catch (SQLException | GeneralSecurityException ex) {
            // Can't tell what the user may still reach: deliver nothing this time
            log.error(ex.toString(), ex);
            return;
        }

        if (!"heartbeat".equals(message)) {

            try {
                Map jsonRoot = new Gson().fromJson(message, Map.class);

                String command = (String) jsonRoot.get("command");

                Integer keyCode = null;
                Double keyCodeDbl = (Double) jsonRoot.get("keyCode");
                if (keyCodeDbl != null) {
                    keyCode = keyCodeDbl.intValue();
                }

                for (String idStr : (ArrayList<String>) jsonRoot.get("id")) {
                    Integer id = Integer.parseInt(idStr);

                    //get servletRequest.getSession() for user
                    UserSchSessions userSchSessions = SecureShellKtrl.getUserSchSessionMap().get(sessionId);
                    if (userSchSessions != null) {
                        SchSession schSession = userSchSessions.getSchSessionMap().get(id);
                        // id can reference a terminal that's already closed on this end (a
                        // stale browser tab, a race with onClose), or one whose SSH handshake
                        // hasn't finished yet (the instance id is reserved in the map before
                        // the commander is set) - ignore it rather than NPE either way.
                        if (schSession == null || schSession.getCommander() == null) {
                            continue;
                        }
                        if (keyCode != null) {
                            if (keyMap.containsKey(keyCode)) {
                                schSession.getCommander().write(keyMap.get(keyCode));
                            }
                        } else {
                            schSession.getCommander().print(command);
                        }
                    }

                }
                //update timeout
                AuthUtil.setTimeout(httpSession);
            } catch (IllegalStateException | JsonSyntaxException | IOException ex) {
                log.error(ex.toString(), ex);
            }
        }
    }

    @OnError
    public void onError(Session session, Throwable t) {
        log.error("Error occurred in WebSocket session ID: {} (Bastillion Session ID: {}) - Exception: {}",
                session != null ? session.getId() : "unknown",
                this.sessionId != null ? this.sessionId : "unknown",
                t.toString(),
                t);
    }


    @OnClose
    public synchronized void onClose() {

        // Authentication can reject a socket before a Bastillion session id is assigned.
        // The container may still invoke onClose for that rejected connection.
        if (sessionId == null) {
            return;
        }

        if (SecureShellKtrl.getUserSchSessionMap() != null) {
            UserSchSessions userSchSessions = SecureShellKtrl.getUserSchSessionMap().get(sessionId);
            if (userSchSessions != null) {
                Map<Integer, SchSession> schSessionMap = userSchSessions.getSchSessionMap();

                // Work from a snapshot. Removing entries while iterating over keySet can
                // throw ConcurrentModificationException and leave SSH sessions connected.
                for (SchSession schSession : new ArrayList<>(schSessionMap.values())) {
                    if (schSession == null) {
                        continue;
                    }
                    if (schSession.getChannel() != null) {
                        schSession.getChannel().disconnect();
                    }
                    if (schSession.getSession() != null) {
                        schSession.getSession().disconnect();
                    }
                    schSession.setChannel(null);
                    schSession.setSession(null);
                    schSession.setInputToChannel(null);
                    schSession.setCommander(null);
                    schSession.setOutFromChannel(null);
                }


                //clear and remove session map for user
                schSessionMap.clear();
                SecureShellKtrl.getUserSchSessionMap().remove(sessionId);
                SessionOutputUtil.removeUserSession(sessionId);
            }
        }


    }


    /**
     * Maps key press events to the ascii values
     */
    static final Map<Integer, byte[]> keyMap;

    static {
        Map<Integer, byte[]> map = new HashMap<>();
        //ESC
        map.put(27, new byte[]{(byte) 0x1b});
        //ENTER
        map.put(13, new byte[]{(byte) 0x0d});
        //LEFT
        map.put(37, new byte[]{(byte) 0x1b, (byte) 0x4f, (byte) 0x44});
        //UP
        map.put(38, new byte[]{(byte) 0x1b, (byte) 0x4f, (byte) 0x41});
        //RIGHT
        map.put(39, new byte[]{(byte) 0x1b, (byte) 0x4f, (byte) 0x43});
        //DOWN
        map.put(40, new byte[]{(byte) 0x1b, (byte) 0x4f, (byte) 0x42});
        //BS
        map.put(8, new byte[]{(byte) 0x7f});
        //TAB
        map.put(9, new byte[]{(byte) 0x09});
        //CTR
        map.put(17, new byte[]{});
        //DEL
        map.put(46, "\033[3~".getBytes());
        //CTR-A
        map.put(65, new byte[]{(byte) 0x01});
        //CTR-B
        map.put(66, new byte[]{(byte) 0x02});
        //CTR-C
        map.put(67, new byte[]{(byte) 0x03});
        //CTR-D
        map.put(68, new byte[]{(byte) 0x04});
        //CTR-E
        map.put(69, new byte[]{(byte) 0x05});
        //CTR-F
        map.put(70, new byte[]{(byte) 0x06});
        //CTR-G
        map.put(71, new byte[]{(byte) 0x07});
        //CTR-H
        map.put(72, new byte[]{(byte) 0x08});
        //CTR-I
        map.put(73, new byte[]{(byte) 0x09});
        //CTR-J
        map.put(74, new byte[]{(byte) 0x0A});
        //CTR-K
        map.put(75, new byte[]{(byte) 0x0B});
        //CTR-L
        map.put(76, new byte[]{(byte) 0x0C});
        //CTR-M
        map.put(77, new byte[]{(byte) 0x0D});
        //CTR-N
        map.put(78, new byte[]{(byte) 0x0E});
        //CTR-O
        map.put(79, new byte[]{(byte) 0x0F});
        //CTR-P
        map.put(80, new byte[]{(byte) 0x10});
        //CTR-Q
        map.put(81, new byte[]{(byte) 0x11});
        //CTR-R
        map.put(82, new byte[]{(byte) 0x12});
        //CTR-S
        map.put(83, new byte[]{(byte) 0x13});
        //CTR-T
        map.put(84, new byte[]{(byte) 0x14});
        //CTR-U
        map.put(85, new byte[]{(byte) 0x15});
        //CTR-V
        map.put(86, new byte[]{(byte) 0x16});
        //CTR-W
        map.put(87, new byte[]{(byte) 0x17});
        //CTR-X
        map.put(88, new byte[]{(byte) 0x18});
        //CTR-Y
        map.put(89, new byte[]{(byte) 0x19});
        //CTR-Z
        map.put(90, new byte[]{(byte) 0x1A});
        //CTR-[
        map.put(219, new byte[]{(byte) 0x1B});
        //CTR-]
        map.put(221, new byte[]{(byte) 0x1D});
        //INSERT
        map.put(45, "\033[2~".getBytes());
        //PG UP
        map.put(33, "\033[5~".getBytes());
        //PG DOWN
        map.put(34, "\033[6~".getBytes());
        //END
        map.put(35, "\033[4~".getBytes());
        //HOME
        map.put(36, "\033[1~".getBytes());

        keyMap = Collections.unmodifiableMap(map);
    }

}

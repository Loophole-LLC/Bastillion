/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.socket;

import jakarta.servlet.http.HttpSession;
import jakarta.websocket.HandshakeResponse;
import jakarta.websocket.server.HandshakeRequest;
import jakarta.websocket.server.ServerEndpointConfig;
import loophole.mvc.filter.SecurityFilter;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Configure web sockets, set the http session and check the handshake's CSRF token
 */
public class GetHttpSessionConfigurator extends ServerEndpointConfig.Configurator {

    /**
     * User property holding whether the handshake carried the session's CSRF token.
     */
    static final String CSRF_VALID = GetHttpSessionConfigurator.class.getName() + ".csrfValid";

    @Override
    public void modifyHandshake(ServerEndpointConfig config,
                                HandshakeRequest request,
                                HandshakeResponse response) {
        HttpSession httpSession = (HttpSession) request.getHttpSession();
        config.getUserProperties().put(HttpSession.class.getName(), httpSession);
        config.getUserProperties().put(CSRF_VALID, hasValidCsrfToken(httpSession, request));
    }

    /**
     * CSRFFilter is not mapped to the WebSocket endpoint, and browsers apply neither CORS nor
     * (for a sibling subdomain or another port on the same host) SameSite=Lax to a WebSocket
     * handshake, so the session cookie alone does not show that Bastillion's own page is
     * connecting. Unlike CSRFFilter, a session that has no token yet is refused. Checked
     * against the token rather than the Origin header, which can't be compared reliably to
     * Host behind a proxy that rewrites it.
     */
    private static boolean hasValidCsrfToken(HttpSession httpSession, HandshakeRequest request) {
        if (httpSession == null) {
            return false;
        }
        try {
            String expected = (String) httpSession.getAttribute(SecurityFilter._CSRF);
            List<String> supplied = request.getParameterMap().get(SecurityFilter._CSRF);
            return expected != null && supplied != null && supplied.size() == 1
                    && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                    supplied.get(0).getBytes(StandardCharsets.UTF_8));
        } catch (IllegalStateException ex) {
            // session was invalidated
            return false;
        }
    }
}

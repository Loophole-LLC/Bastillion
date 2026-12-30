/**
 * Copyright (C) 2026 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.socket;

import jakarta.servlet.http.HttpSession;
import jakarta.websocket.HandshakeResponse;
import jakarta.websocket.server.HandshakeRequest;
import jakarta.websocket.server.ServerEndpointConfig;
import loophole.mvc.filter.SecurityFilter;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The terminal WebSocket handshake is not covered by CSRFFilter, so the configurator has to
 * work out whether Bastillion's own page is the one connecting. SecureShellWS.onOpen acts on
 * the result (see SecureShellWSTest).
 */
class GetHttpSessionConfiguratorTest {

    private static final String TOKEN = "SESSIONTOKEN";

    private static HttpSession sessionWithToken(String token) {
        HttpSession httpSession = mock(HttpSession.class);
        when(httpSession.getAttribute(SecurityFilter._CSRF)).thenReturn(token);
        return httpSession;
    }

    private static Map<String, Object> handshake(HttpSession httpSession, Map<String, List<String>> parameters) {
        Map<String, Object> properties = new HashMap<>();
        ServerEndpointConfig config = mock(ServerEndpointConfig.class);
        when(config.getUserProperties()).thenReturn(properties);
        HandshakeRequest request = mock(HandshakeRequest.class);
        when(request.getHttpSession()).thenReturn(httpSession);
        when(request.getParameterMap()).thenReturn(parameters);

        new GetHttpSessionConfigurator().modifyHandshake(config, request, mock(HandshakeResponse.class));
        return properties;
    }

    private static void assertCsrf(boolean valid, HttpSession httpSession, Map<String, List<String>> parameters) {
        assertEquals(valid, handshake(httpSession, parameters).get(GetHttpSessionConfigurator.CSRF_VALID));
    }

    @Test
    void acceptsTheSessionsToken() {
        HttpSession httpSession = sessionWithToken(TOKEN);
        Map<String, Object> properties = handshake(httpSession, Map.of("_csrf", List.of(TOKEN)));

        assertEquals(true, properties.get(GetHttpSessionConfigurator.CSRF_VALID));
        assertSame(httpSession, properties.get(HttpSession.class.getName()));
    }

    @Test
    void refusesAMissingToken() {
        assertCsrf(false, sessionWithToken(TOKEN), Map.of());
        // what secure_shell.html used to send
        assertCsrf(false, sessionWithToken(TOKEN), Map.of("t", List.of("1767052800000")));
    }

    @Test
    void refusesAWrongToken() {
        assertCsrf(false, sessionWithToken(TOKEN), Map.of("_csrf", List.of("OTHERTOKEN")));
        assertCsrf(false, sessionWithToken(TOKEN), Map.of("_csrf", List.of("")));
    }

    @Test
    void refusesRepeatedTokens() {
        assertCsrf(false, sessionWithToken(TOKEN), Map.of("_csrf", List.of("GUESS", TOKEN)));
    }

    @Test
    void refusesWhenTheSessionHasNoToken() {
        assertCsrf(false, sessionWithToken(null), Map.of("_csrf", List.of("")));
    }

    @Test
    void refusesWithoutASession() {
        assertCsrf(false, null, Map.of("_csrf", List.of(TOKEN)));
    }

    @Test
    void refusesAnInvalidatedSession() {
        HttpSession httpSession = mock(HttpSession.class);
        when(httpSession.getAttribute(SecurityFilter._CSRF)).thenThrow(new IllegalStateException());

        assertCsrf(false, httpSession, Map.of("_csrf", List.of(TOKEN)));
    }
}

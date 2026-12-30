/**
 * Copyright (C) 2013 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.socket;

import com.jcraft.jsch.Channel;
import com.jcraft.jsch.Session;
import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.control.SecureShellKtrl;
import io.bastillion.manage.db.AuthDB;
import io.bastillion.manage.model.Auth;
import io.bastillion.manage.model.SchSession;
import io.bastillion.manage.model.UserSchSessions;
import io.bastillion.manage.util.SessionOutputUtil;
import jakarta.servlet.http.HttpSession;
import jakarta.websocket.CloseReason;
import jakarta.websocket.EndpointConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.PrintStream;
import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.concurrent.ConcurrentHashMap;

import static io.bastillion.common.util.AuthTestSupport.encryptedAttribute;
import static io.bastillion.common.util.AuthTestSupport.timeoutString;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * SecureShellWS is the websocket endpoint carrying every live SSH terminal - onMessage
 * dispatches keystrokes to a JSch PrintStream and onClose tears the SSH channel down. The
 * key security property under test: which terminal a message reaches is decided entirely by
 * this.sessionId (set once in onOpen from the *authenticated* HttpSession and never touched
 * again) - the "id" list in the client-supplied JSON only selects among that connection's own
 * already-registered terminals, never anyone else's. The onMessage/onClose tests below set the
 * private session/sessionId/httpSession fields directly via reflection, the same state a real
 * onOpen would have produced, rather than going through onOpen itself.
 * <p>
 * Every message also re-runs that auth check, so the onMessage tests
 * authenticate first; the tests after them cover a login lost after the socket opened.
 * <p>
 * onOpen's *reject* path is exercised directly further down: the servlet container never runs
 * AuthFilter against this endpoint's WebSocket upgrade request (see AuthFilter/BaseKontroller -
 * both were fixed for the same normalized-path-vs-raw-URI class of bug), so onOpen is the only
 * place actually gating this socket and previously only failed safe by accident, via an uncaught
 * NPE further down the success path. The accept path itself (valid auth) still isn't exercised
 * here, since it spawns a real background thread (SentOutputTask) and hits the DB via
 * UserDB.getUser - same reasoning as onMessage/onClose above.
 */
@ExtendWith(MockitoExtension.class)
class SecureShellWSTest {

    private static final Long SESSION_ID = 42L;

    private final SecureShellWS ws = new SecureShellWS();

    @BeforeEach
    void isolateSchSessionMap() throws Exception {
        SecureShellKtrl.setUserSchSessionMap(new ConcurrentHashMap<>());
        setField("sessionId", SESSION_ID);
        setField("httpSession", mock(HttpSession.class));
    }

    private MockedStatic<AuthDB> authDB;

    @AfterEach
    void resetSchSessionMap() {
        SecureShellKtrl.setUserSchSessionMap(new ConcurrentHashMap<>());
        if (authDB != null) {
            authDB.close();
        }
    }

    /**
     * Gives this connection an HttpSession that passes AuthUtil.authenticatedUserType, the
     * state of a socket whose login is still valid. AuthDB stays mocked until the test ends, so
     * a test can then revoke the token by restubbing AuthDB.isAuthorized.
     */
    private HttpSession authenticate(int timeoutMinutes) throws Exception {
        HttpSession httpSession = mock(HttpSession.class);
        // lenient: tests that then revoke the token never reach the timeout or this AuthDB stub
        lenient().when(httpSession.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("token123"));
        lenient().when(httpSession.getAttribute(AuthUtil.USER_ID)).thenReturn(encryptedAttribute("5"));
        lenient().when(httpSession.getAttribute(AuthUtil.TIMEOUT)).thenReturn(timeoutString(timeoutMinutes));
        setField("httpSession", httpSession);
        authDB = mockStatic(AuthDB.class);
        authDB.when(() -> AuthDB.isAuthorized(5L, "token123")).thenReturn(Auth.MANAGER);
        return httpSession;
    }

    private HttpSession authenticate() throws Exception {
        return authenticate(10);
    }

    private void setField(String name, Object value) throws Exception {
        Field field = SecureShellWS.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(ws, value);
    }

    private jakarta.websocket.Session openWebSocketSession() throws Exception {
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);
        when(wsSession.isOpen()).thenReturn(true);
        setField("session", wsSession);
        return wsSession;
    }

    private PrintStream registerOwnTerminal(int instanceId) {
        PrintStream commander = mock(PrintStream.class);
        SchSession schSession = new SchSession();
        schSession.setCommander(commander);

        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(instanceId, schSession);
        SecureShellKtrl.getUserSchSessionMap().put(SESSION_ID, sessions);
        return commander;
    }

    private static CloseReason.CloseCode closeCodeFrom(jakarta.websocket.Session wsSession) throws Exception {
        ArgumentCaptor<CloseReason> captor = ArgumentCaptor.forClass(CloseReason.class);
        verify(wsSession).close(captor.capture());
        return captor.getValue().getCloseCode();
    }

    // ---- onOpen: the auth gate ----------------------------------------------------------
    // AuthFilter is never invoked for this endpoint's WebSocket upgrade request at the
    // container level, so onOpen itself must refuse an unauthenticated connection - it can't
    // rely on a filter upstream. Each test overrides the @BeforeEach's default mock httpSession
    // with one missing whatever piece of valid auth it's checking.

    @Test
    void rejectsConnectionWhenNoHttpSessionIsAvailable() throws Exception {
        setField("httpSession", null);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);
        EndpointConfig config = mock(EndpointConfig.class);
        when(config.getUserProperties()).thenReturn(new HashMap<>());

        ws.onOpen(wsSession, config);

        assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
    }

    @Test
    void rejectsConnectionWhenSessionHasNoAuthToken() throws Exception {
        setField("httpSession", mock(HttpSession.class)); // no attributes stubbed -> all null
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);

        ws.onOpen(wsSession, null); // httpSession already set - onOpen never touches config

        assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
    }

    @Test
    void rejectsConnectionWhenAuthDbNoLongerRecognizesTheToken() throws Exception {
        HttpSession httpSession = mock(HttpSession.class);
        when(httpSession.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("stale-token"));
        when(httpSession.getAttribute(AuthUtil.USER_ID)).thenReturn(encryptedAttribute("5"));
        setField("httpSession", httpSession);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            authDB.when(() -> AuthDB.isAuthorized(5L, "stale-token")).thenReturn(null);

            ws.onOpen(wsSession, null);

            assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
        }
    }

    @Test
    void rejectsConnectionFromASessionStillOnTheDefaultPassword() throws Exception {
        HttpSession httpSession = authenticate();
        when(httpSession.getAttribute(AuthUtil.PASSWORD_CHANGE_REQUIRED)).thenReturn(Boolean.TRUE);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);

        ws.onOpen(wsSession, null);

        assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
    }

    @Test
    void rejectsConnectionFromASessionThatMustEnrollInOtp() throws Exception {
        HttpSession httpSession = authenticate();
        // lenient: read after the password-change flag, a different getAttribute argument
            org.mockito.Mockito.lenient().when(httpSession.getAttribute(AuthUtil.OTP_ENROLLMENT_REQUIRED)).thenReturn(Boolean.TRUE);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);

        ws.onOpen(wsSession, null);

        assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
    }

    @Test
    void rejectsConnectionWhenSessionHasTimedOut() throws Exception {
        HttpSession httpSession = mock(HttpSession.class);
        when(httpSession.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("token123"));
        when(httpSession.getAttribute(AuthUtil.USER_ID)).thenReturn(encryptedAttribute("5"));
        when(httpSession.getAttribute(AuthUtil.TIMEOUT)).thenReturn(timeoutString(-10));
        setField("httpSession", httpSession);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            authDB.when(() -> AuthDB.isAuthorized(5L, "token123")).thenReturn(Auth.MANAGER);

            ws.onOpen(wsSession, null);

            assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
        }
    }

    @Test
    void rejectsConnectionWhenSessionHasNoTimeoutRecorded() throws Exception {
        // A valid auth token but no "timeout" attribute at all - AuthFilter treats this the
        // same as expired (isAdmin = false), so onOpen must too.
        HttpSession httpSession = mock(HttpSession.class);
        when(httpSession.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("token123"));
        when(httpSession.getAttribute(AuthUtil.USER_ID)).thenReturn(encryptedAttribute("5"));
        setField("httpSession", httpSession);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            authDB.when(() -> AuthDB.isAuthorized(5L, "token123")).thenReturn(Auth.MANAGER);

            ws.onOpen(wsSession, null);

            assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
        }
    }

    @Test
    void rejectsAnAuthenticatedConnectionWithoutAValidCsrfToken() throws Exception {
        // A page on a sibling subdomain or another port gets the session cookie sent for it, so
        // the login is valid; only the missing token gives it away.
        assertRejectedWithoutTouchingTerminals(Boolean.FALSE);
    }

    @Test
    void rejectsAnAuthenticatedConnectionWhoseCsrfTokenWasNeverChecked() throws Exception {
        assertRejectedWithoutTouchingTerminals(null);
    }

    private void assertRejectedWithoutTouchingTerminals(Boolean csrfValid) throws Exception {
        authenticate();
        setField("sessionId", null); // a new socket, not yet tied to a Bastillion session
        registerOwnTerminal(1);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);
        EndpointConfig config = mock(EndpointConfig.class);
        HashMap<String, Object> properties = new HashMap<>();
        properties.put(GetHttpSessionConfigurator.CSRF_VALID, csrfValid);
        when(config.getUserProperties()).thenReturn(properties);

        ws.onOpen(wsSession, config);
        ws.onClose(); // the container calls this for the refused socket too

        assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
        assertTrue(SecureShellKtrl.getUserSchSessionMap().containsKey(SESSION_ID),
                "a refused socket must not tear down the user's open terminals");
    }

    @Test
    void doesNotThrowWhenClosingAnAlreadyBrokenSocketAfterRejectingAuth() throws Exception {
        setField("httpSession", null);
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);
        org.mockito.Mockito.doThrow(new java.io.IOException("already broken")).when(wsSession).close(any());
        EndpointConfig config = mock(EndpointConfig.class);
        when(config.getUserProperties()).thenReturn(new HashMap<>());

        assertDoesNotThrow(() -> ws.onOpen(wsSession, config));
    }

    // ---- onMessage --------------------------------------------------------------------

    @Test
    void plainCommandIsPrintedVerbatimToTheMatchingTerminal() throws Exception {
        authenticate();
        openWebSocketSession();
        PrintStream commander = registerOwnTerminal(1);

        ws.onMessage("{\"id\":[\"1\"],\"command\":\"ls -la; rm -rf /\"}");

        verify(commander).print("ls -la; rm -rf /");
    }

    @Test
    void keyCodeWritesTheMappedControlBytes() throws Exception {
        authenticate();
        openWebSocketSession();
        PrintStream commander = registerOwnTerminal(1);

        // 67 -> CTRL-C in SecureShellWS.keyMap, i.e. byte 0x03 (ETX).
        ws.onMessage("{\"id\":[\"1\"],\"keyCode\":67}");

        verify(commander).write(new byte[]{0x03});
    }

    @Test
    void unmappedKeyCodeIsSilentlyIgnored() throws Exception {
        authenticate();
        openWebSocketSession();
        PrintStream commander = registerOwnTerminal(1);

        ws.onMessage("{\"id\":[\"1\"],\"keyCode\":99999}");

        verify(commander, never()).write((byte[]) org.mockito.ArgumentMatchers.any());
        verify(commander, never()).print(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void heartbeatIsIgnoredAndDoesNotResetSessionTimeout() throws Exception {
        openWebSocketSession();
        HttpSession httpSession = authenticate();

        ws.onMessage("heartbeat");

        verify(httpSession, never()).setAttribute(eq("timeout"), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void commandWithValidAuthExtendsTheSessionTimeout() throws Exception {
        openWebSocketSession();
        HttpSession httpSession = authenticate();
        registerOwnTerminal(1);

        ws.onMessage("{\"id\":[\"1\"],\"command\":\"ls\"}");

        verify(httpSession).setAttribute(eq(AuthUtil.TIMEOUT), any());
    }

    // ---- onMessage: authorization lost after the socket opened ------
    // onOpen used to be the only auth check, so an already open terminal kept forwarding
    // keystrokes after its login was revoked, timed out or logged out. Each case must drop the
    // command, close the socket and disconnect the SSH channel behind it.

    @Test
    void revokedLoginCannotSendCommandsToAnAlreadyOpenTerminal() throws Exception {
        jakarta.websocket.Session wsSession = openWebSocketSession();
        authenticate();
        RegisteredTerminal terminal = registerOwnSshTerminal(1);
        // e.g. the user was deleted, or logged in elsewhere and replaced the token
        authDB.when(() -> AuthDB.isAuthorized(5L, "token123")).thenReturn(null);

        ws.onMessage("{\"id\":[\"1\"],\"command\":\"id\"}");

        assertTerminalShutDown(wsSession, terminal);
    }

    @Test
    void timedOutLoginCannotSendCommandsOrReviveTheSession() throws Exception {
        jakarta.websocket.Session wsSession = openWebSocketSession();
        HttpSession httpSession = authenticate(-10);
        RegisteredTerminal terminal = registerOwnSshTerminal(1);

        ws.onMessage("{\"id\":[\"1\"],\"command\":\"id\"}");

        assertTerminalShutDown(wsSession, terminal);
        // A keystroke must not push the expired timeout forward - that would make AuthFilter
        // accept the browser's ordinary /admin/* requests again.
        verify(httpSession, never()).setAttribute(eq(AuthUtil.TIMEOUT), any());
    }

    @Test
    void loggedOutSessionCannotSendCommandsToAnAlreadyOpenTerminal() throws Exception {
        jakarta.websocket.Session wsSession = openWebSocketSession();
        HttpSession httpSession = mock(HttpSession.class);
        // AuthUtil.deleteAllSession invalidates the HttpSession at logout
        when(httpSession.getAttribute(any())).thenThrow(new IllegalStateException("invalidated"));
        setField("httpSession", httpSession);
        RegisteredTerminal terminal = registerOwnSshTerminal(1);

        ws.onMessage("{\"id\":[\"1\"],\"command\":\"id\"}");

        assertTerminalShutDown(wsSession, terminal);
    }

    @Test
    void heartbeatClosesAnIdleTerminalWhoseLoginWasRevoked() throws Exception {
        jakarta.websocket.Session wsSession = openWebSocketSession();
        authenticate();
        RegisteredTerminal terminal = registerOwnSshTerminal(1);
        authDB.when(() -> AuthDB.isAuthorized(5L, "token123")).thenReturn(null);

        ws.onMessage("heartbeat");

        assertTerminalShutDown(wsSession, terminal);
    }

    @Test
    void closeIfNoLongerAuthenticatedLeavesAValidSocketOpen() throws Exception {
        jakarta.websocket.Session wsSession = mock(jakarta.websocket.Session.class);
        setField("session", wsSession);
        authenticate();
        RegisteredTerminal terminal = registerOwnSshTerminal(1);

        assertFalse(ws.closeIfNoLongerAuthenticated());

        verify(wsSession, never()).close(any());
        verify(terminal.channel, never()).disconnect();
        assertTrue(SecureShellKtrl.getUserSchSessionMap().containsKey(SESSION_ID));
    }

    @Test
    void sshChannelsAreTornDownEvenIfClosingTheSocketFails() throws Exception {
        jakarta.websocket.Session wsSession = openWebSocketSession();
        org.mockito.Mockito.doThrow(new java.io.IOException("already broken")).when(wsSession).close(any());
        authenticate();
        RegisteredTerminal terminal = registerOwnSshTerminal(1);
        authDB.when(() -> AuthDB.isAuthorized(5L, "token123")).thenReturn(null);

        assertTrue(ws.closeIfNoLongerAuthenticated());

        verify(terminal.channel).disconnect();
        verify(terminal.jschSession).disconnect();
        assertFalse(SecureShellKtrl.getUserSchSessionMap().containsKey(SESSION_ID));
    }

    private record RegisteredTerminal(PrintStream commander, Channel channel, Session jschSession) {
    }

    private RegisteredTerminal registerOwnSshTerminal(int instanceId) {
        PrintStream commander = mock(PrintStream.class);
        Channel channel = mock(Channel.class);
        Session jschSession = mock(Session.class);
        SchSession schSession = sshSession(channel, jschSession);
        schSession.setCommander(commander);

        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(instanceId, schSession);
        SecureShellKtrl.getUserSchSessionMap().put(SESSION_ID, sessions);
        return new RegisteredTerminal(commander, channel, jschSession);
    }

    private static void assertTerminalShutDown(jakarta.websocket.Session wsSession, RegisteredTerminal terminal)
            throws Exception {
        verify(terminal.commander, never()).print(org.mockito.ArgumentMatchers.anyString());
        verify(terminal.commander, never()).write((byte[]) any());
        assertEquals(CloseReason.CloseCodes.VIOLATED_POLICY, closeCodeFrom(wsSession));
        verify(terminal.channel).disconnect();
        verify(terminal.jschSession).disconnect();
        assertFalse(SecureShellKtrl.getUserSchSessionMap().containsKey(SESSION_ID));
    }

    @Test
    void malformedJsonIsLoggedNotThrown() throws Exception {
        authenticate();
        openWebSocketSession();

        assertDoesNotThrow(() -> ws.onMessage("not valid json {{{"));
    }

    @Test
    void aClientCannotReachAnotherSessionsTerminalByGuessingItsId() throws Exception {
        authenticate();
        openWebSocketSession();
        // Another (still-open) user's terminal, tracked under a different Bastillion
        // sessionId than this connection's.
        long otherSessionId = 999L;
        PrintStream otherCommander = mock(PrintStream.class);
        SchSession otherSchSession = new SchSession();
        otherSchSession.setCommander(otherCommander);
        UserSchSessions otherSessions = new UserSchSessions();
        otherSessions.getSchSessionMap().put(1, otherSchSession);
        SecureShellKtrl.getUserSchSessionMap().put(otherSessionId, otherSessions);
        // This connection (SESSION_ID) has no terminals registered at all.

        assertDoesNotThrow(() -> ws.onMessage("{\"id\":[\"1\"],\"command\":\"whoami\"}"));

        verify(otherCommander, never()).print(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void unregisteredInstanceIdWithinOwnSessionIsIgnoredNotCrashed() throws Exception {
        // References an instance id (2) that was never added to this connection's own
        // session - e.g. a closed/stale terminal tab. Must be skipped, not NPE.
        authenticate();
        openWebSocketSession();
        PrintStream commander = registerOwnTerminal(1);

        assertDoesNotThrow(() -> ws.onMessage("{\"id\":[\"2\"],\"command\":\"whoami\"}"));

        verify(commander, never()).print(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void instanceIdStillMidHandshakeIsIgnoredNotCrashed() throws Exception {
        // SSHUtil.reserveNextInstanceId (see SSHUtil.java) puts a SchSession into the map
        // to claim its instance id atomically before the SSH handshake finishes, so there's
        // a real window where the map holds a SchSession with every field - including
        // getCommander() - still null. A keystroke landing in that window must be skipped,
        // not NPE, the same as a completely unregistered id.
        authenticate();
        openWebSocketSession();
        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(1, new SchSession());
        SecureShellKtrl.getUserSchSessionMap().put(SESSION_ID, sessions);

        assertDoesNotThrow(() -> ws.onMessage("{\"id\":[\"1\"],\"command\":\"whoami\"}"));
    }

    // ---- onClose ------------------------------------------------------------------------

    @Test
    void onCloseDisconnectsEverySshChannelAndClearsSessionState() throws Exception {
        Channel channel1 = mock(Channel.class);
        Session jschSession1 = mock(Session.class);
        Channel channel2 = mock(Channel.class);
        Session jschSession2 = mock(Session.class);

        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(1, sshSession(channel1, jschSession1));
        sessions.getSchSessionMap().put(2, sshSession(channel2, jschSession2));
        SecureShellKtrl.getUserSchSessionMap().put(SESSION_ID, sessions);

        ws.onClose();

        verify(channel1).disconnect();
        verify(jschSession1).disconnect();
        verify(channel2).disconnect();
        verify(jschSession2).disconnect();
        assertTrue(sessions.getSchSessionMap().isEmpty());
        assertFalse(SecureShellKtrl.getUserSchSessionMap().containsKey(SESSION_ID));
    }

    @Test
    void onCloseRemovesBufferedTerminalOutputForTheSession() throws Exception {
        SessionOutputUtil.addOutput(newBufferedOutput(SESSION_ID, 1));
        char[] text = "leftover output".toCharArray();
        SessionOutputUtil.addToOutput(SESSION_ID, 1, text, 0, text.length);

        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(1, sshSession(mock(Channel.class), mock(Session.class)));
        SecureShellKtrl.getUserSchSessionMap().put(SESSION_ID, sessions);

        ws.onClose();

        assertTrue(SessionOutputUtil.getOutput(null, SESSION_ID, null).isEmpty());
    }

    @Test
    void onCloseWithNoRegisteredSessionsDoesNotThrow() {
        assertDoesNotThrow(ws::onClose);
    }

    @Test
    void onCloseBeforeAuthenticationAssignsASessionIdDoesNotThrow() throws Exception {
        SecureShellWS unopenedSocket = new SecureShellWS();

        assertDoesNotThrow(unopenedSocket::onClose);
    }

    private static SchSession sshSession(Channel channel, Session session) {
        SchSession schSession = new SchSession();
        schSession.setChannel(channel);
        schSession.setSession(session);
        return schSession;
    }

    private static io.bastillion.manage.model.SessionOutput newBufferedOutput(long sessionId, int instanceId) {
        io.bastillion.manage.model.SessionOutput sessionOutput = new io.bastillion.manage.model.SessionOutput();
        sessionOutput.setSessionId(sessionId);
        sessionOutput.setInstanceId(instanceId);
        return sessionOutput;
    }

}

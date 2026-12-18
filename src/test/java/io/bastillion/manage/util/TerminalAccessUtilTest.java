/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.util;

import com.jcraft.jsch.Channel;
import com.jcraft.jsch.Session;
import io.bastillion.manage.db.DbTestSupport;
import io.bastillion.manage.model.HostSystem;
import io.bastillion.manage.model.SchSession;
import io.bastillion.manage.model.UserSchSessions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.PrintStream;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Taking a user out of a profile, or a system out of one, takes effect on what is already
 * queued and already open, not only on what is queued next.
 * <p>
 * Fixture: admin2 (Administrator, id 1) in profile "stage" (id 1) holding host-b (id 2) and
 * host-c (id 3); manager (Manager, id 2) in no profile.
 */
class TerminalAccessUtilTest {

    private static final long ADMIN = 1L;
    private static final long MANAGER = 2L;
    private static final long HOST_B = 2L;
    private static final long HOST_C = 3L;

    private Connection con;

    @BeforeEach
    void setUp() throws SQLException {
        con = DbTestSupport.newConnection();
        exec("create table status (id INTEGER, user_id INTEGER, status_cd varchar not null default 'INITIAL', foreign key (id) references system(id) on delete cascade, foreign key (user_id) references users(id) on delete cascade, primary key(id, user_id))");
        exec("insert into users (id, username, user_type) values (1, 'admin2', 'A'), (2, 'manager', 'M')");
        exec("insert into system (id, display_nm, username, host, port, authorized_keys) values"
                + " (1, 'host-a', 'u', 'a', 22, '~/.ssh/authorized_keys'),"
                + " (2, 'host-b', 'u', 'b', 22, '~/.ssh/authorized_keys'),"
                + " (3, 'host-c', 'u', 'c', 22, '~/.ssh/authorized_keys')");
        exec("insert into profiles (id, nm, desc) values (1, 'stage', 'stage')");
        exec("insert into system_map (profile_id, system_id) values (1, 2), (1, 3)");
        exec("insert into user_map (user_id, profile_id) values (1, 1)");
    }

    @AfterEach
    void tearDown() throws SQLException {
        con.close();
    }

    private void exec(String sql) throws SQLException {
        try (Statement stmt = con.createStatement()) {
            stmt.executeUpdate(sql);
        }
    }

    private Set<Long> queued(long userId) throws SQLException {
        Set<Long> ids = new HashSet<>();
        try (Statement stmt = con.createStatement();
             ResultSet rs = stmt.executeQuery("select id from status where user_id=" + userId)) {
            while (rs.next()) {
                ids.add(rs.getLong("id"));
            }
        }
        return ids;
    }

    private static SchSession terminal(long userId, long systemId) {
        HostSystem hostSystem = new HostSystem();
        hostSystem.setId(systemId);
        hostSystem.setDisplayNm("host-" + systemId);
        SchSession schSession = new SchSession();
        schSession.setUserId(userId);
        schSession.setHostSystem(hostSystem);
        schSession.setSession(mock(Session.class));
        schSession.setChannel(mock(Channel.class));
        schSession.setCommander(mock(PrintStream.class));
        return schSession;
    }

    @Test
    void administratorIsEntitledToTheirProfilesSystemsOnly() throws SQLException {
        assertEquals(Optional.of(Set.of(HOST_B, HOST_C)), TerminalAccessUtil.entitledSystemIds(con, ADMIN));
    }

    @Test
    void managerIsEntitledToEverySystem() throws SQLException {
        assertEquals(Optional.empty(), TerminalAccessUtil.entitledSystemIds(con, MANAGER));
    }

    @Test
    void deletedUserIsEntitledToNothing() throws SQLException {
        exec("delete from users where id=1");
        assertEquals(Optional.of(Set.of()), TerminalAccessUtil.entitledSystemIds(con, ADMIN));
    }

    @Test
    void managerChangedToAdministratorLosesSystemsOutsideTheirProfiles() throws SQLException {
        exec("update users set user_type='A' where id=2");
        assertEquals(Optional.of(Set.of()), TerminalAccessUtil.entitledSystemIds(con, MANAGER));
    }

    @Test
    void queuedSystemIsDroppedOnceTheUserLeavesTheProfile() throws SQLException {
        exec("insert into status (id, user_id) values (2, 1), (3, 1)");
        TerminalAccessUtil.deleteUnentitledStatus(con, ADMIN);
        assertEquals(Set.of(HOST_B, HOST_C), queued(ADMIN));

        exec("delete from user_map where user_id=1");
        TerminalAccessUtil.deleteUnentitledStatus(con, ADMIN);
        assertEquals(Set.of(), queued(ADMIN));
    }

    @Test
    void queuedSystemIsDroppedOnceItLeavesTheProfile() throws SQLException {
        exec("insert into status (id, user_id) values (2, 1), (3, 1)");
        exec("delete from system_map where system_id=3");
        TerminalAccessUtil.deleteUnentitledStatus(con, ADMIN);
        assertEquals(Set.of(HOST_B), queued(ADMIN));
    }

    @Test
    void managersQueueIsLeftAlone() throws SQLException {
        exec("insert into status (id, user_id) values (1, 2), (3, 2)");
        TerminalAccessUtil.deleteUnentitledStatus(con, MANAGER);
        assertEquals(Set.of(1L, HOST_C), queued(MANAGER));
    }

    @Test
    void openTerminalOnALostSystemIsDisconnectedAndTheRestKept() throws SQLException {
        UserSchSessions sessions = new UserSchSessions();
        SchSession onB = terminal(ADMIN, HOST_B);
        SchSession onC = terminal(ADMIN, HOST_C);
        Session sshOnC = onC.getSession();
        Channel channelOnC = onC.getChannel();
        sessions.getSchSessionMap().put(1, onB);
        sessions.getSchSessionMap().put(2, onC);
        exec("delete from system_map where system_id=3");

        int closed = TerminalAccessUtil.closeUnentitledTerminals(con, 99L, sessions, new HashMap<>());

        assertEquals(1, closed);
        assertEquals(List.of(1), List.copyOf(sessions.getSchSessionMap().keySet()));
        verify(channelOnC).disconnect();
        verify(sshOnC).disconnect();
        assertNull(onC.getCommander());
        verify(onB.getSession(), never()).disconnect();
    }

    @Test
    void everyTerminalClosesWhenTheUserLeavesTheirOnlyProfile() throws SQLException {
        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(1, terminal(ADMIN, HOST_B));
        sessions.getSchSessionMap().put(2, terminal(ADMIN, HOST_C));
        exec("delete from user_map where user_id=1");

        assertEquals(2, TerminalAccessUtil.closeUnentitledTerminals(con, 99L, sessions, new HashMap<>()));
        assertTrue(sessions.getSchSessionMap().isEmpty());
    }

    @Test
    void managersTerminalsStayOpen() throws SQLException {
        UserSchSessions sessions = new UserSchSessions();
        sessions.getSchSessionMap().put(1, terminal(MANAGER, 1L));

        assertEquals(0, TerminalAccessUtil.closeUnentitledTerminals(con, 98L, sessions, new HashMap<>()));
        assertFalse(sessions.getSchSessionMap().isEmpty());
    }
}

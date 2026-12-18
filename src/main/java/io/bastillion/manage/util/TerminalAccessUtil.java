/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.util;

import io.bastillion.manage.control.SecureShellKtrl;
import io.bastillion.manage.model.Auth;
import io.bastillion.manage.model.SchSession;
import io.bastillion.manage.model.UserSchSessions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Whether a user may still reach a system, checked when it's used rather than only when a
 * terminal was queued. Profiles are how a Manager gives an Administrator hosts and takes them
 * away again; taking one away used to stop only new queue entries, so a terminal already open,
 * a system already queued, or a stored script sent into open shells kept working on hosts the
 * user had lost.
 * <p>
 * Entitlement is read from the database each time, not the session, so it also follows a
 * change of account type and a deleted account.
 */
public class TerminalAccessUtil {

    private static final Logger log = LoggerFactory.getLogger(TerminalAccessUtil.class);
    private static final Logger systemAuditLogger = LoggerFactory.getLogger("io.bastillion.manage.util.SystemAudit");

    private TerminalAccessUtil() {
    }

    /**
     * @param con    DB connection
     * @param userId user id
     * @return empty if the user may reach every system (a Manager); otherwise the ids of the
     * systems in the user's profiles, which is an empty set for a user who no longer exists
     */
    public static Optional<Set<Long>> entitledSystemIds(Connection con, Long userId) throws SQLException {
        String userType = null;
        try (PreparedStatement stmt = con.prepareStatement("select user_type from users where id=?")) {
            stmt.setLong(1, userId);
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    userType = rs.getString("user_type");
                }
            }
        }
        if (userType == null) {
            return Optional.of(Set.of());
        }
        if (Auth.MANAGER.equals(userType)) {
            return Optional.empty();
        }
        Set<Long> ids = new HashSet<>();
        try (PreparedStatement stmt = con.prepareStatement(
                "select distinct m.system_id from system_map m, user_map um where m.profile_id=um.profile_id and um.user_id=?")) {
            stmt.setLong(1, userId);
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    ids.add(rs.getLong("system_id"));
                }
            }
        }
        return Optional.of(ids);
    }

    /**
     * Deletes the user's queued systems (the status table) that they may no longer reach, so
     * a row queued before a profile change can't open a shell after it.
     *
     * @param con    DB connection
     * @param userId user id
     */
    public static void deleteUnentitledStatus(Connection con, Long userId) throws SQLException {
        try (PreparedStatement stmt = con.prepareStatement(
                "delete from status where user_id=?"
                        + " and not exists (select 1 from users u where u.id=? and u.user_type=?)"
                        + " and id not in (select m.system_id from system_map m, user_map um"
                        + " where m.profile_id=um.profile_id and um.user_id=?)")) {
            stmt.setLong(1, userId);
            stmt.setLong(2, userId);
            stmt.setString(3, Auth.MANAGER);
            stmt.setLong(4, userId);
            stmt.execute();
        }
    }

    /**
     * Disconnects the terminals of one Bastillion login that are on systems its user may no
     * longer reach.
     *
     * @param sessionId Bastillion session id
     * @return how many terminals were closed
     */
    public static int closeUnentitledTerminals(Long sessionId) throws SQLException, GeneralSecurityException {
        if (sessionId == null) {
            return 0;
        }
        UserSchSessions userSchSessions = SecureShellKtrl.getUserSchSessionMap().get(sessionId);
        if (userSchSessions == null || userSchSessions.getSchSessionMap().isEmpty()) {
            return 0;
        }
        try (Connection con = DBUtils.getConn()) {
            return closeUnentitledTerminals(con, sessionId, userSchSessions, new HashMap<>());
        }
    }

    /**
     * Disconnects every open terminal, for every login, on a system its user may no longer
     * reach. Called in the same request as a change to profiles, users or systems, so the
     * change takes effect at once rather than at the user's next keystroke or heartbeat.
     *
     * @return how many terminals were closed
     */
    public static int closeAllUnentitledTerminals() {
        Map<Long, UserSchSessions> sessions = SecureShellKtrl.getUserSchSessionMap();
        if (sessions.isEmpty()) {
            return 0;
        }
        int closed = 0;
        try (Connection con = DBUtils.getConn()) {
            Map<Long, Optional<Set<Long>>> entitlementByUser = new HashMap<>();
            for (Map.Entry<Long, UserSchSessions> entry : new ArrayList<>(sessions.entrySet())) {
                closed += closeUnentitledTerminals(con, entry.getKey(), entry.getValue(), entitlementByUser);
            }
        } catch (SQLException | GeneralSecurityException ex) {
            // Each open terminal still rechecks on its next message or heartbeat
            log.error("Could not check open terminals against the access change", ex);
        }
        return closed;
    }

    static int closeUnentitledTerminals(Connection con, Long sessionId, UserSchSessions userSchSessions,
                                        Map<Long, Optional<Set<Long>>> entitlementByUser) throws SQLException {
        int closed = 0;
        Map<Integer, SchSession> schSessionMap = userSchSessions.getSchSessionMap();
        for (Map.Entry<Integer, SchSession> entry : new ArrayList<>(schSessionMap.entrySet())) {
            SchSession schSession = entry.getValue();
            if (schSession == null || schSession.getHostSystem() == null || schSession.getUserId() == null) {
                continue;
            }
            Optional<Set<Long>> entitled = entitlementByUser.get(schSession.getUserId());
            if (entitled == null) {
                entitled = entitledSystemIds(con, schSession.getUserId());
                entitlementByUser.put(schSession.getUserId(), entitled);
            }
            Long systemId = schSession.getHostSystem().getId();
            if (entitled.isPresent() && !entitled.get().contains(systemId)) {
                disconnect(sessionId, entry.getKey(), schSessionMap);
                systemAuditLogger.info("Closed terminal {} on system {} ({}) for user id {}: no longer assigned to that system",
                        entry.getKey(), systemId, schSession.getHostSystem().getDisplayNm(), schSession.getUserId());
                closed++;
            }
        }
        return closed;
    }

    /**
     * Disconnects one terminal's SSH channel and session and removes it, and its output, from
     * the login's maps.
     *
     * @param sessionId     Bastillion session id
     * @param instanceId    terminal instance id
     * @param schSessionMap the login's terminals
     */
    public static void disconnect(Long sessionId, Integer instanceId, Map<Integer, SchSession> schSessionMap) {
        SchSession schSession = schSessionMap.remove(instanceId);
        if (schSession != null) {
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
        SessionOutputUtil.removeOutput(sessionId, instanceId);
    }
}

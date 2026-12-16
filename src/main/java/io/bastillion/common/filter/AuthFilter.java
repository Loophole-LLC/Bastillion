/**
 * Copyright (C) 2013 Loophole, LLC
 * <p>
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.common.filter;

import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.model.Auth;
import io.bastillion.manage.util.HostKeyAlert;
import loophole.mvc.filter.SecurityFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.text.ParseException;
import java.util.Set;

/**
 * Filter determines if admin user is authenticated
 */
public class AuthFilter implements Filter {

    private static final Logger log = LoggerFactory.getLogger(AuthFilter.class);

    /**
     * Request attribute holding the number of host keys currently refusing connections, read
     * by the navigation fragment to badge the Host Keys link.
     */
    public static final String BLOCKED_HOST_KEYS = "blockedHostKeyCount";

    private static final String PASSWORD_CHANGE_PAGE = "/admin/userSettings.ktrl?defaultPassword=true";
    // The only paths a session still on the default password may reach: the settings page
    // and the form post that changes the password.
    private static final Set<String> PASSWORD_CHANGE_PATHS = Set.of(
            "/admin/userSettings.ktrl", "/admin/passwordSubmit.ktrl");

    private static final String OTP_ENROLLMENT_PAGE = "/admin/viewOTP.ktrl?";
    // The only paths a session that must enroll in OTP may reach: the enrollment page, the QR
    // code image it shows, and the form post that saves the secret.
    private static final Set<String> OTP_ENROLLMENT_PATHS = Set.of(
            "/admin/viewOTP.ktrl", "/admin/qrImage.ktrl", "/admin/otpSubmit.ktrl");

    public void init(FilterConfig config) throws ServletException {

    }

    public void destroy() {
    }

    /**
     * doFilter determines if user is an administrator or redirect to login page
     *
     * @param req   task request
     * @param resp  task response
     * @param chain filter chain
     * @throws ServletException
     */
    public void doFilter(ServletRequest req, ServletResponse resp, FilterChain chain) throws ServletException {


        HttpServletRequest servletRequest = (HttpServletRequest) req;
        HttpServletResponse servletResponse = (HttpServletResponse) resp;
        boolean isAdmin = false;

        try {
            //valid, non-expired auth token for a known user, or null
            String userType = AuthUtil.authenticatedUserType(servletRequest.getSession());

            if (userType != null) {
                // Normalized servlet path, not the raw request URI - see BaseKontroller.execute()
                // for why raw getRequestURI() + contains() is unsafe for path-based auth decisions.
                String uri = servletRequest.getServletPath();
                if (Auth.MANAGER.equals(userType)) {
                    isAdmin = true;
                } else if (!uri.contains("/manage/") && Auth.ADMINISTRATOR.equals(userType)) {
                    isAdmin = true;
                }
                AuthUtil.setUserType(servletRequest.getSession(), userType);
                //extend the window on activity
                AuthUtil.setTimeout(servletRequest.getSession());

                // Published here rather than read from the navigation fragment directly:
                // Thymeleaf 3.1 restricts calling static methods from expressions (static
                // fields, as the fragment uses elsewhere, are still fine), and a template
                // reaching into the data layer for a live count is the wrong shape anyway.
                // Managers only - nobody else can act on it. HostKeyAlert caches, so this is
                // not a query per request.
                if (Auth.MANAGER.equals(userType)) {
                    servletRequest.setAttribute(BLOCKED_HOST_KEYS, HostKeyAlert.blockingCount());
                }
            }

            //if not admin redirect to login page
            if (!isAdmin) {
                AuthUtil.deleteAllSession(servletRequest.getSession());
                servletResponse.sendRedirect(servletRequest.getContextPath() + "/");
            } else if (AuthUtil.isPasswordChangeRequired(servletRequest.getSession())
                    && !PASSWORD_CHANGE_PATHS.contains(servletRequest.getServletPath())) {
                // Signed in with the default password: only the page that changes it is
                // reachable until it is changed. Logout (/logout.ktrl) is outside this filter.
                redirectWithCsrf(servletRequest, servletResponse, PASSWORD_CHANGE_PAGE);
            } else if (!AuthUtil.isPasswordChangeRequired(servletRequest.getSession())
                    && AuthUtil.isOtpEnrollmentRequired(servletRequest.getSession())
                    && !OTP_ENROLLMENT_PATHS.contains(servletRequest.getServletPath())) {
                // OTP is required and this user hasn't enrolled: only enrollment is reachable.
                // Checked after the password, so a first login changes that first.
                redirectWithCsrf(servletRequest, servletResponse, OTP_ENROLLMENT_PAGE);
            } else {
                chain.doFilter(req, resp);
            }
        } catch (SQLException | ParseException | IOException | GeneralSecurityException ex) {
            AuthUtil.deleteAllSession(servletRequest.getSession());
            log.error(ex.toString(), ex);
            throw new ServletException("Request processing failed");
        }
    }

    /**
     * CSRFFilter runs after this one and checks GETs too, so the redirect carries the
     * session's token, as DispatcherServlet adds it to a "redirect:".
     *
     * @param page context-relative path ending in "?" or in a query string
     */
    private static void redirectWithCsrf(HttpServletRequest request, HttpServletResponse response, String page)
            throws IOException {
        response.sendRedirect(request.getContextPath() + page + (page.endsWith("?") ? "" : "&")
                + SecurityFilter._CSRF + "=" + request.getSession().getAttribute(SecurityFilter._CSRF));
    }
}

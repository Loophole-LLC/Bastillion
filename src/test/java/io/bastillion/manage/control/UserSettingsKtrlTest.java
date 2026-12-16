/**
 * Copyright (C) 2013 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.control;

import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.db.AuthDB;
import io.bastillion.manage.db.SystemDB;
import io.bastillion.manage.db.UserThemeDB;
import io.bastillion.manage.model.Auth;
import io.bastillion.manage.model.UserSettings;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.lang.reflect.Field;

import static io.bastillion.common.util.AuthTestSupport.encryptedAttribute;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * These endpoints are reachable by any authenticated account (/admin/* admits both account
 * types), and a POST that simply omits the form fields used to reach a null model object and
 * come back as an HTTP 500 instead of a validation message.
 */
@ExtendWith(MockitoExtension.class)
class UserSettingsKtrlTest {

    @Mock
    private HttpServletRequest request;

    @Mock
    private HttpServletResponse response;

    @Mock
    private HttpSession session;

    private static void set(UserSettingsKtrl ktrl, String name, Object value) throws Exception {
        Field field = UserSettingsKtrl.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(ktrl, value);
    }

    @Test
    void theBoundModelsAreNeverNullSoAParameterlessPostValidatesInsteadOfFailing() {
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);

        // Nothing bound: BaseKontroller only default-constructs a model object when a request
        // parameter names it, so these are what passwordSubmit/themeSubmit see for a POST with
        // no fields at all.
        ktrl.validatePasswordSubmit();

        assertTrue(ktrl.hasErrors());
        assertEquals("Required", ktrl.getFieldErrors().get("auth.password"));
        assertEquals("Required", ktrl.getFieldErrors().get("auth.passwordConfirm"));
        assertEquals("Required", ktrl.getFieldErrors().get("auth.prevPassword"));
    }

    @Test
    void themeSubmitHasAUserSettingsToWriteIntoWithNothingBound() throws Exception {
        // themeSubmit has no @Validate guard, so a POST with no userSettings.* parameters went
        // straight into the method body and dereferenced a null field.
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);

        Field field = UserSettingsKtrl.class.getDeclaredField("userSettings");
        field.setAccessible(true);
        assertNotNull(field.get(ktrl));
    }

    /**
     * The request binder writes UserSettings' fields directly, without its setters - which
     * are what split the submitted terminal colors into the bg and fg columns that are
     * saved. From 6.0.0 to 6.0.2 nothing re-ran them, so saved colors were empty.
     */
    @Test
    void themeSubmitSavesTerminalColorsBoundStraightIntoTheirFields() throws Exception {
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);
        UserSettings bound = new UserSettings();
        for (String[] property : new String[][]{{"plane", "#000000,#00FF00"},
                {"theme", "#2e3436,#cc0000,#4e9a06,#c4a000,#3465a4,#75507b,#06989a,#d3d7cf,"
                        + "#555753,#ef2929,#8ae234,#fce94f,#729fcf,#ad7fa8,#34e2e2,#eeeeec"},
                {"uiTheme", "<not a theme>"}}) {
            Field field = UserSettings.class.getDeclaredField(property[0]);
            field.setAccessible(true);
            field.set(bound, property[1]);
        }
        set(ktrl, "userSettings", bound);

        try (MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class);
             MockedStatic<UserThemeDB> themeDB = mockStatic(UserThemeDB.class)) {
            authUtil.when(() -> AuthUtil.getUserId(any())).thenReturn(1L);

            ktrl.themeSubmit();

            themeDB.verify(() -> UserThemeDB.saveTheme(eq(1L), any(UserSettings.class)));
        }
        assertEquals("#000000", bound.getBg());
        assertEquals("#00FF00", bound.getFg());
        assertEquals(16, bound.getColors().length);
        assertEquals(UserSettings.DARK, bound.getUiTheme());
    }

    @Test
    void acceptsAFullyPopulatedPasswordChange() throws Exception {
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);
        Auth auth = new Auth();
        auth.setPrevPassword("oldPassword1!");
        auth.setPassword("newPassword1!");
        auth.setPasswordConfirm("newPassword1!");
        set(ktrl, "auth", auth);

        ktrl.validatePasswordSubmit();

        assertFalse(ktrl.hasErrors());
    }

    // --- a session signed in with the default password (AuthUtil.PASSWORD_CHANGE_REQUIRED) ---

    private UserSettingsKtrl passwordChangeController(String newPassword) throws Exception {
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);
        Auth auth = new Auth();
        auth.setPrevPassword(AuthUtil.DEFAULT_PASSWORD);
        auth.setPassword(newPassword);
        auth.setPasswordConfirm(newPassword);
        set(ktrl, "auth", auth);
        when(request.getSession()).thenReturn(session);
        return ktrl;
    }

    @Test
    void changingTheDefaultPasswordLiftsTheRestrictionAndContinuesToOtpEnrollment() throws Exception {
        UserSettingsKtrl ktrl = passwordChangeController("newPassword1!");
        when(session.getAttribute(AuthUtil.PASSWORD_CHANGE_REQUIRED)).thenReturn(Boolean.TRUE);

        when(session.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("tok-123"));
        when(session.getAttribute(AuthUtil.USER_ID)).thenReturn(encryptedAttribute("1"));

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            authDB.when(() -> AuthDB.updatePassword(any(Auth.class))).thenReturn(true);
            authDB.when(() -> AuthDB.getSharedSecret(1L)).thenReturn(null);

            // oneTimePassword=optional in the bundled config, so a user with no OTP secret
            // goes on to enrollment, which the default-password page had been put in front of
            assertEquals("redirect:/admin/viewOTP.ktrl", ktrl.passwordSubmit());
        }
        verify(session).removeAttribute(AuthUtil.PASSWORD_CHANGE_REQUIRED);
    }

    @Test
    void changingTheDefaultPasswordGoesToTheMenuWhenAlreadyEnrolledInOtp() throws Exception {
        UserSettingsKtrl ktrl = passwordChangeController("newPassword1!");
        when(session.getAttribute(AuthUtil.PASSWORD_CHANGE_REQUIRED)).thenReturn(Boolean.TRUE);

        when(session.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("tok-123"));
        when(session.getAttribute(AuthUtil.USER_ID)).thenReturn(encryptedAttribute("1"));

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            authDB.when(() -> AuthDB.updatePassword(any(Auth.class))).thenReturn(true);
            authDB.when(() -> AuthDB.getSharedSecret(1L)).thenReturn("JBSWY3DPEHPK3PXP");

            assertEquals("redirect:/admin/menu.html", ktrl.passwordSubmit());
        }
        verify(session).removeAttribute(AuthUtil.PASSWORD_CHANGE_REQUIRED);
    }

    @Test
    void anOrdinaryPasswordChangeDoesNotDetourToOtpEnrollment() throws Exception {
        UserSettingsKtrl ktrl = passwordChangeController("newPassword1!");

        when(session.getAttribute(AuthUtil.AUTH_TOKEN)).thenReturn(encryptedAttribute("tok-123"));

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            authDB.when(() -> AuthDB.updatePassword(any(Auth.class))).thenReturn(true);

            assertEquals("redirect:/admin/menu.html", ktrl.passwordSubmit());
            authDB.verify(() -> AuthDB.getSharedSecret(any()), never());
        }
        verify(session, never()).removeAttribute(AuthUtil.PASSWORD_CHANGE_REQUIRED);
    }

    @Test
    void theDefaultPasswordIsNeverAcceptedAsTheNewPassword() throws Exception {
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);
        Auth auth = new Auth();
        auth.setPrevPassword(AuthUtil.DEFAULT_PASSWORD);
        auth.setPassword(AuthUtil.DEFAULT_PASSWORD);
        auth.setPasswordConfirm(AuthUtil.DEFAULT_PASSWORD);
        set(ktrl, "auth", auth);

        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class)) {
            assertEquals("/admin/user_settings.html", ktrl.passwordSubmit());
            assertTrue(ktrl.hasErrors());
            authDB.verify(() -> AuthDB.updatePassword(any()), never());
        }
    }

    // --- importAppKeySubmit replaces the application SSH keypair for every managed system ---

    @Test
    void refusesAnApplicationKeyImportWithNoKeyMaterialRatherThanFailing() throws Exception {
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);
        when(request.getSession()).thenReturn(session);

        try (MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class);
             MockedStatic<SystemDB> systemDB = mockStatic(SystemDB.class)) {
            authUtil.when(() -> AuthUtil.getUserType(session)).thenReturn(Auth.MANAGER);
            systemDB.when(SystemDB::getSystemCount).thenReturn(0);

            String forward = ktrl.importAppKeySubmit();

            assertEquals("/admin/user_settings.html", forward);
            assertTrue(ktrl.getErrors().contains("Both the private key and the public key are required"));
        }
    }

    @Test
    void refusesAnApplicationKeyImportFromANonManager() throws Exception {
        // Checked server-side, not just hidden in the UI: /admin/* is reachable by
        // non-manager account types too.
        UserSettingsKtrl ktrl = new UserSettingsKtrl(request, response);
        when(request.getSession()).thenReturn(session);

        try (MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class);
             MockedStatic<SystemDB> systemDB = mockStatic(SystemDB.class)) {
            authUtil.when(() -> AuthUtil.getUserType(session)).thenReturn(Auth.ADMINISTRATOR);
            systemDB.when(SystemDB::getSystemCount).thenReturn(3);

            ktrl.importAppKeySubmit();

            assertTrue(ktrl.getErrors().contains("Only managers can replace the application SSH key"));
        }
    }
}

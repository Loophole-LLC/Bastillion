/**
 * Copyright (C) 2013 Loophole, LLC
 *
 * Licensed under The Prosperity Public License 3.0.0
 */
package io.bastillion.manage.control;

import io.bastillion.common.util.AuthUtil;
import io.bastillion.manage.db.AuthDB;
import io.bastillion.manage.util.OTPUtil;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;

/**
 * Enrollment saves the secret the server generated (kept in the session), only once the user
 * proves their authenticator holds it with a matching code, and only for a user who has no
 * secret yet. The form used to post the secret back as a hidden field and that value was
 * saved unchecked.
 */
@ExtendWith(MockitoExtension.class)
class OTPKtrlTest {

    private static final String SERVER_SECRET = "SERVERSECRETAAAA";

    @Mock
    private HttpServletRequest request;

    @Mock
    private HttpServletResponse response;

    @Mock
    private HttpSession session;

    private OTPKtrl ktrl() {
        lenient().when(request.getSession()).thenReturn(session);
        return new OTPKtrl(request, response);
    }

    /** Runs otpSubmit with the user unenrolled and SERVER_SECRET in the session. */
    private String submit(OTPKtrl ktrl, MockedStatic<AuthDB> authDB, MockedStatic<AuthUtil> authUtil) throws Exception {
        authUtil.when(() -> AuthUtil.getUserId(session)).thenReturn(1L);
        authUtil.when(() -> AuthUtil.getOTPSecret(session)).thenReturn(SERVER_SECRET);
        authUtil.when(() -> AuthUtil.getAuthToken(session)).thenReturn("tok");
        authDB.when(() -> AuthDB.getSharedSecret(1L)).thenReturn(null);
        return ktrl.otpSubmit();
    }

    @Test
    void savesTheSessionSecretNotThePostedOneWhenTheCodeMatches() throws Exception {
        OTPKtrl ktrl = ktrl();
        ktrl.sharedSecret = "ATTACKERCHOSEN22";
        ktrl.otpCode = "123456";
        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class);
             MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class);
             MockedStatic<OTPUtil> otpUtil = mockStatic(OTPUtil.class)) {
            otpUtil.when(() -> OTPUtil.verifyToken(SERVER_SECRET, 123456L)).thenReturn(true);

            String result = submit(ktrl, authDB, authUtil);

            assertEquals("redirect:/logout.ktrl", result);
            authDB.verify(() -> AuthDB.updateSharedSecret(SERVER_SECRET, "tok"));
            authDB.verify(() -> AuthDB.updateSharedSecret("ATTACKERCHOSEN22", "tok"), never());
            authUtil.verify(() -> AuthUtil.setOTPSecret(session, null));
        }
    }

    @Test
    void wrongCodeSavesNothingAndShowsThePageAgain() throws Exception {
        OTPKtrl ktrl = ktrl();
        ktrl.otpCode = "000000";
        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class);
             MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class);
             MockedStatic<OTPUtil> otpUtil = mockStatic(OTPUtil.class)) {
            otpUtil.when(() -> OTPUtil.verifyToken(anyString(), anyLong())).thenReturn(false);

            String result = submit(ktrl, authDB, authUtil);

            assertEquals("/admin/two-factor_otp.html", result);
            assertEquals(SERVER_SECRET, ktrl.sharedSecret);
            authDB.verify(() -> AuthDB.updateSharedSecret(any(), any()), never());
        }
    }

    @Test
    void missingOrMalformedCodeSavesNothing() throws Exception {
        for (String code : new String[]{null, "", "12345", "1234567", "abcdef"}) {
            OTPKtrl ktrl = ktrl();
            ktrl.otpCode = code;
            try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class);
                 MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class);
                 MockedStatic<OTPUtil> otpUtil = mockStatic(OTPUtil.class)) {

                assertEquals("/admin/two-factor_otp.html", submit(ktrl, authDB, authUtil), "code " + code);
                authDB.verify(() -> AuthDB.updateSharedSecret(any(), any()), never());
                otpUtil.verify(() -> OTPUtil.verifyToken(anyString(), anyLong()), never());
            }
        }
    }

    @Test
    void noSecretInTheSessionGoesBackToEnrollment() throws Exception {
        OTPKtrl ktrl = ktrl();
        ktrl.otpCode = "123456";
        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class);
             MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class)) {
            authUtil.when(() -> AuthUtil.getUserId(session)).thenReturn(1L);
            authUtil.when(() -> AuthUtil.getOTPSecret(session)).thenReturn(null);
            authDB.when(() -> AuthDB.getSharedSecret(1L)).thenReturn(null);

            assertEquals("redirect:/admin/viewOTP.ktrl", ktrl.otpSubmit());
            authDB.verify(() -> AuthDB.updateSharedSecret(any(), any()), never());
        }
    }

    @Test
    void enrolledUserCannotReplaceTheirSecret() throws Exception {
        OTPKtrl ktrl = ktrl();
        ktrl.otpCode = "123456";
        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class);
             MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class)) {
            authUtil.when(() -> AuthUtil.getUserId(session)).thenReturn(1L);
            authDB.when(() -> AuthDB.getSharedSecret(1L)).thenReturn("EXISTINGSECRET22");

            assertEquals("redirect:/admin/menu.html", ktrl.otpSubmit());
            assertEquals("redirect:/admin/menu.html", ktrl.viewOTP());
            authDB.verify(() -> AuthDB.updateSharedSecret(any(), any()), never());
            authUtil.verify(() -> AuthUtil.setOTPSecret(any(), any()), never());
        }
    }

    @Test
    void unenrolledUserGetsAFreshSecretInTheSession() throws Exception {
        OTPKtrl ktrl = ktrl();
        try (MockedStatic<AuthDB> authDB = mockStatic(AuthDB.class);
             MockedStatic<AuthUtil> authUtil = mockStatic(AuthUtil.class)) {
            authUtil.when(() -> AuthUtil.getUserId(session)).thenReturn(1L);
            authDB.when(() -> AuthDB.getSharedSecret(1L)).thenReturn(null);

            assertEquals("/admin/two-factor_otp.html", ktrl.viewOTP());
            authUtil.verify(() -> AuthUtil.setOTPSecret(session, ktrl.sharedSecret));
        }
    }
}

package com.identityos.onboarding_and_identity_service.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class LoginMfaPolicyTests {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test void passwordAndEmailOtpRequireMfaEvenWhenFlagIsFalse() throws Exception {
        assertTrue(LoginMfaPolicy.requiresMfa(mapper.readTree("""
                {"mfa":false,"authenticationMethods":["PASSWORD","EMAIL_OTP"]}
                """)));
    }

    @Test void passwordOnlyDoesNotRequireMfa() throws Exception {
        assertFalse(LoginMfaPolicy.requiresMfa(mapper.readTree("""
                {"mfa":false,"authenticationMethods":["PASSWORD"]}
                """)));
    }

    @Test void explicitMfaIsStillEnforced() throws Exception {
        assertTrue(LoginMfaPolicy.requiresMfa(mapper.readTree("{\"mfa\":true}")));
    }
}

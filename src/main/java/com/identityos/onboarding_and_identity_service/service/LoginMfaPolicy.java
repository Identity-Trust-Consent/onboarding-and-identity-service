package com.identityos.onboarding_and_identity_service.service;

import com.fasterxml.jackson.databind.JsonNode;

/** Detect MFA even when an older client omitted the explicit flag. */
public final class LoginMfaPolicy {
    private LoginMfaPolicy() {}

    public static boolean requiresMfa(JsonNode schema) {
        if (schema.path("mfa").asBoolean(false)) return true;
        return isPasswordEmailOtp(schema);
    }

    public static boolean isPasswordEmailOtp(JsonNode schema) {
        JsonNode methods = schema.path("authenticationMethods");
        if (!methods.isArray()) return false;
        boolean password = false;
        boolean emailOtp = false;
        for (JsonNode method : methods) {
            password |= "PASSWORD".equalsIgnoreCase(method.asText());
            emailOtp |= "EMAIL_OTP".equalsIgnoreCase(method.asText());
        }
        return password && emailOtp;
    }
}

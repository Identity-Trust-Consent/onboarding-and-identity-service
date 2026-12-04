package com.identityos.onboarding_and_identity_service.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient;
import com.identityos.onboarding_and_identity_service.client.KeycloakAdminClient;
import com.identityos.onboarding_and_identity_service.dto.ApplicationResponse;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityAuthResponse;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityLoginRequest;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityProfileCompleteRequest;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityProfileResponse;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityRegisterRequest;
import com.identityos.onboarding_and_identity_service.dto.IdentityUserResponse;
import com.identityos.onboarding_and_identity_service.dto.UserMigrationUserRequest;
import com.identityos.onboarding_and_identity_service.repository.IdentityUserRepository;
import com.identityos.onboarding_and_identity_service.repository.OrganizationRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.Map;

@Service
public class HostedIdentityService {
    public void endUserSession(String sessionId) { keycloakAdminClient.endUserSession(sessionId); }
    @org.springframework.beans.factory.annotation.Autowired
    private HostedIdentityVerificationService loginVerification;
    private final OrganizationRepository organizationRepository;
    private final IdentityUserRepository identityUserRepository;
    private final KeycloakAdminClient keycloakAdminClient;
    private final OnboardingAuditService auditService;
    private final TrustSignalClient trustSignalClient;
    private final org.springframework.mail.javamail.JavaMailSender mailSender;
    private final String mailFrom;
    private final String applicationUrl;

    public HostedIdentityService(
            OrganizationRepository organizationRepository,
            IdentityUserRepository identityUserRepository,
            KeycloakAdminClient keycloakAdminClient,
            OnboardingAuditService auditService,
            TrustSignalClient trustSignalClient,
            org.springframework.mail.javamail.JavaMailSender mailSender,
            @org.springframework.beans.factory.annotation.Value("${organization-registration.mail.from}") String mailFrom,
            @org.springframework.beans.factory.annotation.Value("${identity-os.guardian.application-url:http://localhost:9091/}") String applicationUrl) {
        this.organizationRepository = organizationRepository;
        this.identityUserRepository = identityUserRepository;
        this.keycloakAdminClient = keycloakAdminClient;
        this.auditService = auditService;
        this.trustSignalClient = trustSignalClient;
        this.mailSender = mailSender;
        this.mailFrom = mailFrom;
        this.applicationUrl = applicationUrl;
    }

    @org.springframework.transaction.annotation.Transactional
    public HostedIdentityAuthResponse register(HostedIdentityRegisterRequest request) {
        ApplicationResponse application = approvedApplication(request.clientId(), request.redirectUri());
        String externalUsername = firstPresent(request.fields(), "username", "email", "mobile");
        String password = stringValue(request.fields().get("password"));
        String email = stringValue(request.fields().get("email"));

        if (externalUsername.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Username, email, or mobile is required.");
        }
        if (password.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is required.");
        }

        boolean minor = validateMinorRegistration(request);
        externalUsername = externalUsername(application.applicationId(), externalUsername);
        String keycloakUsername = keycloakUsername(application.applicationId(), externalUsername);
        try {
            String keycloakUserId = keycloakAdminClient.createApplicationUser(
                    keycloakUsername,
                    externalUsername,
                    password,
                    email,
                    application.organizationId(),
                    application.applicationId(),
                    request.clientId(),
                    request.fields(), !minor);
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                new org.springframework.transaction.support.TransactionSynchronization() {
                    @Override public void afterCompletion(int status) {
                        if (status != STATUS_COMMITTED) {
                            try { keycloakAdminClient.deleteNewApplicationUser(keycloakUserId); }
                            catch (RuntimeException error) {
                                org.slf4j.LoggerFactory.getLogger(HostedIdentityService.class)
                                    .error("Unable to remove Keycloak user after registration rollback: {}", keycloakUserId, error);
                            }
                        }
                    }
                });
            HostedIdentityAuthResponse response = new HostedIdentityAuthResponse(
                    true,
                    "Registration completed successfully.",
                    externalUsername,
                    keycloakUserId,
                    null,
                    null,
                    null,
                    null);
            java.util.UUID identityUserId = upsertIdentityUser(application, externalUsername, keycloakUsername, keycloakUserId, email, request.fields(), request.verificationStatus(), "SELF_REGISTRATION", minor);
            if (minor) {
                identityUserRepository.insertGuardian(identityUserId, request.guardian(), minorAadhaar(request.fields()));
                var guardian = request.guardian();
                String childName = firstPresent(request.fields(), "name", "fullName", "firstName", "username", "email");
                org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                    new org.springframework.transaction.support.TransactionSynchronization() {
                        @Override public void afterCommit() {
                            try {
                                var message = new org.springframework.mail.SimpleMailMessage();
                                message.setFrom(mailFrom);
                                message.setTo(guardian.email());
                                message.setSubject("Parent or guardian consent requested");
                                message.setText("Hello " + guardian.name() + ",\n\n" + childName
                                    + " registered for " + application.applicationName()
                                    + ". Parent or guardian consent is needed to complete registration. "
                                    + "Please sign in or register at " + applicationUrl + ".\n\nIdentity OS");
                                mailSender.send(message);
                            } catch (RuntimeException error) {
                                // The registration transaction is already committed; a notification failure
                                // must not turn a successful registration into an apparent failure.
                                org.slf4j.LoggerFactory.getLogger(HostedIdentityService.class).error("Guardian notification could not be delivered for user {}", identityUserId, error);
                            }
                        }
                    });
            }
            auditService.hostedIdentityRegistered(
                    application.organizationId(),
                    application.applicationId(),
                    request.clientId(),
                    externalUsername,
                    response);
            recordRegistrationSignals(application, externalUsername, request.verificationStatus());
            return response;
        } catch (IllegalStateException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Registration could not be completed.", exception);
        } catch (RestClientResponseException exception) {
            if (exception.getStatusCode().value() == 409) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Username is already registered.", exception);
            }
            String detail = exception.getResponseBodyAsString();
            String message = detail == null || detail.isBlank()
                    ? "Unable to create user in Keycloak."
                    : "Unable to create user in Keycloak: " + detail;
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, message, exception);
        }
    }

    public HostedIdentityAuthResponse login(HostedIdentityLoginRequest request) {
        return login(request, null);
    }

    public HostedIdentityAuthResponse login(HostedIdentityLoginRequest request, String sourceAddress) {
        ApplicationResponse application = approvedApplication(request.clientId(), request.redirectUri());
        String externalUsername = firstPresent(request.fields(), "username", "email", "mobile");
        String password = stringValue(request.fields().get("password"));

        boolean emailOtpVerified = false;
        var loginSchema = organizationRepository.findApprovedSchemaForClient(request.clientId(), "LOGIN");
        if (loginSchema.isPresent()) {
            try {
                var policy = new com.fasterxml.jackson.databind.ObjectMapper().readTree(loginSchema.get().schemaJson());
                if (policy == null || !policy.isObject() || (policy.has("mfa") && !policy.path("mfa").isBoolean()))
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Published login configuration is invalid.");
                if (LoginMfaPolicy.requiresMfa(policy)) {
                    if (!LoginMfaPolicy.isPasswordEmailOtp(policy) || loginVerification == null)
                        throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "This login configuration is unavailable.");
                    loginVerification.consumeLoginOtp(request.clientId(), externalUsername, stringValue(request.fields().get("email")), stringValue(request.fields().get("emailVerificationId")), loginSchema.get().versionId());
                    emailOtpVerified = true;
                }
            } catch (com.fasterxml.jackson.core.JsonProcessingException ex) { throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Published login configuration is invalid.", ex); }
        }

        if (externalUsername.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Username, email, or mobile is required.");
        }
        if (password.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is required.");
        }
        externalUsername = externalUsername(application.applicationId(), externalUsername);

        var existingIdentity = identityUserRepository.findByApplicationAndUsername(application.applicationId(), externalUsername);
        if (existingIdentity.isPresent() && !"ACTIVE".equalsIgnoreCase(existingIdentity.get().status())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Account is inactive.");
        }
        JsonNode token;
        try {
            token = authenticateApplicationUser(application.applicationId(), externalUsername, password);
        } catch (HttpClientErrorException.Unauthorized exception) {
            recordLoginSignal(application, externalUsername, "LOGIN_FAILED", "FAILED", Map.of("reason", "unauthorized"));
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid username or password.", exception);
        } catch (HttpClientErrorException.BadRequest exception) {
            String detail = exception.getResponseBodyAsString();
            String message = detail == null || detail.isBlank()
                    ? "Invalid username or password."
                    : "Unable to login through Keycloak: " + detail;
            recordLoginSignal(application, externalUsername, "LOGIN_FAILED", "FAILED", Map.of("reason", message));
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, message, exception);
        }
        HostedIdentityAuthResponse response = new HostedIdentityAuthResponse(
                true,
                "Login successful.",
                externalUsername,
                null,
                token.path("access_token").asText(null),
                token.path("refresh_token").asText(null),
                token.path("token_type").asText("Bearer"),
                token.path("expires_in").isNumber() ? token.path("expires_in").asLong() : null);
        auditService.hostedIdentityLogin(
                application.organizationId(),
                application.applicationId(),
                request.clientId(),
                externalUsername,
                response);
        String canonicalSubject = identityUserRepository.findByApplicationAndUsername(application.applicationId(), externalUsername)
                .map(IdentityUserResponse::subjectId).orElse(null);
        trustSignalClient.recordLogin(response.accessToken(), application.organizationId(), application.applicationId(), canonicalSubject, emailOtpVerified);
        trustSignalClient.recordNetwork(response.accessToken(), application.organizationId(), application.applicationId(), canonicalSubject, sourceAddress);
        return response;
    }

    private void rejectUnsupportedMfaLogin(String clientId) {
        var schema = organizationRepository.findApprovedSchemaForClient(clientId, "LOGIN");
        if (schema.isEmpty()) return;
        try {
            var root = new com.fasterxml.jackson.databind.ObjectMapper().readTree(schema.get().schemaJson());
            if (root == null || !root.isObject() || (root.has("mfa") && !root.get("mfa").isBoolean()))
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Published login configuration is invalid.");
            if (LoginMfaPolicy.requiresMfa(root))
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "MFA login is not configured for this authentication flow. Contact your administrator.");
        } catch (com.fasterxml.jackson.core.JsonProcessingException exception) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Published login configuration is invalid.", exception);
        }
    }

    public HostedIdentityProfileResponse profile(String clientId, String username) {
        ApplicationResponse application = approvedApplication(clientId, null);
        String externalUsername = externalUsername(application.applicationId(), username);
        IdentityUserResponse user = identityUserRepository.findByApplicationAndUsername(application.applicationId(), externalUsername)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Identity profile was not found."));
        Map<String, Object> attributes = new LinkedHashMap<>(identityUserRepository.findAttributes(user.id()));
        Map<String, Object> fields = new LinkedHashMap<>(attributes);
        fields.put("username", user.username());
        if (user.email() != null && !user.email().isBlank()) fields.put("email", user.email());
        if (user.mobileNumber() != null && !user.mobileNumber().isBlank()) fields.put("mobile", user.mobileNumber());
        if (user.firstName() != null && !user.firstName().isBlank()) fields.put("firstName", user.firstName());
        if (user.lastName() != null && !user.lastName().isBlank()) fields.put("lastName", user.lastName());

        Map<String, Object> verificationStatus = new LinkedHashMap<>();
        verificationStatus.put("email", Map.of("verified", Boolean.TRUE.equals(user.emailVerified())));
        verificationStatus.put("mobile", Map.of("verified", Boolean.TRUE.equals(user.mobileVerified())));
        attributes.forEach((key, value) -> {
            if (key != null && key.endsWith("_verified")) {
                String fieldName = key.substring(0, key.length() - "_verified".length());
                verificationStatus.put(fieldName, Map.of("verified", "true".equalsIgnoreCase(String.valueOf(value))));
            }
        });

        return new HostedIdentityProfileResponse(
                clientId,
                application.organizationId(),
                application.applicationId(),
                application.applicationName(),
                user.username(),
                fields,
                verificationStatus);
    }

    public HostedIdentityProfileResponse completeProfile(HostedIdentityProfileCompleteRequest request) {
        ApplicationResponse application = approvedApplication(request.clientId(), null);
        String externalUsername = externalUsername(application.applicationId(), request.username());
        var existingIdentity = identityUserRepository.findByApplicationAndUsername(application.applicationId(), externalUsername);
        if (existingIdentity.isPresent() && !"ACTIVE".equalsIgnoreCase(existingIdentity.get().status())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Inactive accounts cannot complete a profile.");
        }
        Map<String, Object> fields = new LinkedHashMap<>(request.fields());
        fields.put("username", externalUsername);
        String keycloakUsername = keycloakUsername(application.applicationId(), externalUsername);
        String email = stringValue(fields.get("email"));
        upsertIdentityUser(application, externalUsername, keycloakUsername, null, email, fields, request.verificationStatus(), "PROFILE_COMPLETION", false);
        trustSignalClient.record(
                externalUsername,
                application.organizationId(),
                application.applicationId(),
                "PROFILE_COMPLETED",
                "SUCCESS",
                Map.of("source", "profile-completion"));
        recordRegistrationSignals(application, externalUsername, request.verificationStatus());
        return profile(request.clientId(), externalUsername);
    }

    private void recordRegistrationSignals(
            ApplicationResponse application,
            String externalUsername,
            Map<String, Object> verificationStatus) {
        trustSignalClient.record(
                externalUsername,
                application.organizationId(),
                application.applicationId(),
                "IDENTITY_REGISTERED",
                "SUCCESS",
                Map.of("source", "self-registration"));
        if (verificationStatus == null || verificationStatus.isEmpty()) {
            return;
        }
        verificationStatus.forEach((fieldName, value) -> {
            if (!isVerified(value)) {
                return;
            }
            String normalized = fieldName == null ? "" : fieldName.trim().toLowerCase();
            String signalType;
            if (normalized.contains("email")) {
                signalType = "EMAIL_VERIFIED";
            } else if (normalized.contains("mobile") || normalized.contains("phone")) {
                signalType = "MOBILE_VERIFIED";
            } else if (normalized.contains("aadhaar") || normalized.contains("aadhar")) {
                signalType = "AADHAAR_VERIFIED";
            } else if (normalized.contains("pan")) {
                signalType = "PAN_VERIFIED";
            } else {
                signalType = "IDENTITY_FIELD_VERIFIED";
            }
            trustSignalClient.record(
                    externalUsername,
                    application.organizationId(),
                    application.applicationId(),
                    signalType,
                    "SUCCESS",
                    Map.of("fieldName", fieldName == null ? "unknown" : fieldName));
        });
    }

    private void recordLoginSignal(
            ApplicationResponse application,
            String externalUsername,
            String signalType,
            String outcome,
            Map<String, Object> metadata) {
        trustSignalClient.record(
                externalUsername,
                application.organizationId(),
                application.applicationId(),
                signalType,
                outcome,
                metadata);
    }

    private boolean isVerified(Object value) {
        if (value instanceof Map<?, ?> statusMap) {
            Object verifiedValue = statusMap.get("verified");
            return Boolean.TRUE.equals(verifiedValue) || "true".equalsIgnoreCase(String.valueOf(verifiedValue));
        }
        return Boolean.TRUE.equals(value) || "true".equalsIgnoreCase(String.valueOf(value));
    }

    private ApplicationResponse approvedApplication(String clientId, String redirectUri) {
        ApplicationResponse application = organizationRepository.findApplicationByClientId(clientId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Application not found."));
        if (!"ACTIVE".equalsIgnoreCase(application.status())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Application is not active.");
        }
        if (redirectUri != null && !redirectUri.isBlank() && !redirectUri.equals(application.redirectUri())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Redirect URI is not registered for this application.");
        }
        return application;
    }

    private String keycloakUsername(String applicationId, String externalUsername) {
        return (applicationId + "_" + externalUsername.trim().replaceAll("[^A-Za-z0-9._@-]", "_")).toLowerCase();
    }

    private String externalUsername(String applicationId, String username) {
        String trimmed = username.trim();
        String prefix = applicationId.toLowerCase() + "_";
        return trimmed.toLowerCase().startsWith(prefix) ? trimmed.substring(prefix.length()) : trimmed;
    }

    private String legacyKeycloakUsername(String applicationId, String externalUsername) {
        return applicationId + "_" + externalUsername.trim().replaceAll("[^A-Za-z0-9._@-]", "_");
    }

    private JsonNode authenticateApplicationUser(String applicationId, String externalUsername, String password) {
        String normalizedUsername = keycloakUsername(applicationId, externalUsername);
        try {
            return authenticateUsernameWithSetupRepair(normalizedUsername, externalUsername, password);
        } catch (HttpClientErrorException.Unauthorized | HttpClientErrorException.BadRequest exception) {
            String legacyUsername = legacyKeycloakUsername(applicationId, externalUsername);
            if (legacyUsername.equals(normalizedUsername)) {
                throw exception;
            }
            return authenticateUsernameWithSetupRepair(legacyUsername, externalUsername, password);
        }
    }

    private JsonNode authenticateUsernameWithSetupRepair(String keycloakUsername, String externalUsername, String password) {
        // Required actions must be completed in Keycloak, never cleared by an unauthenticated login.
        return keycloakAdminClient.authenticateApplicationUser(keycloakUsername, password);
    }

    private boolean isAccountSetupError(RestClientResponseException exception) {
        String detail = exception.getResponseBodyAsString();
        return detail != null && detail.toLowerCase().contains("account is not fully set up");
    }

    private String minorAadhaar(Map<String, Object> fields) {
        return firstPresent(fields, "aadhaar", "aadhar", "aadhaar_no", "aadhar_no", "aadhaarNumber", "aadharNumber");
    }

    private boolean validateMinorRegistration(HostedIdentityRegisterRequest request) {
        String birth = firstPresent(request.fields(), "date_of_birth", "dateOfBirth", "dob", "birthdate", "birthDate");
        var schema = organizationRepository.findApprovedSchemaForClient(request.clientId(), "REGISTRATION");
        if (schema.isPresent()) {
            try {
                var root = new com.fasterxml.jackson.databind.ObjectMapper().readTree(schema.get().schemaJson());
                var configured = root.path("registrationFields");
                if (!configured.isArray()) configured = root.path("fields");
                if (configured.isArray()) for (var field : configured) {
                    String name = field.path("name").asText("");
                    String normalized = name.toLowerCase(java.util.Locale.ROOT).replaceAll("[^a-z0-9]", "");
                    if ("date".equalsIgnoreCase(field.path("type").asText()) || java.util.Set.of("dob", "dateofbirth", "birthdate").contains(normalized)) {
                        String configuredBirth = stringValue(request.fields().get(name));
                        if (configuredBirth.isBlank() || (!birth.isBlank() && !birth.equals(configuredBirth)))
                            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The configured date of birth is required and must match.");
                        birth = configuredBirth;
                        break;
                    }
                }
            } catch (com.fasterxml.jackson.core.JsonProcessingException exception) {
                throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Registration schema is invalid.", exception);
            }
        }
        if (birth.isBlank()) {
            if (request.guardian() != null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Minor date of birth is required.");
            return false;
        }
        try {
            java.time.LocalDate date = java.time.LocalDate.parse(birth);
            if (date.isAfter(java.time.LocalDate.now())) throw new IllegalArgumentException();
            boolean minor = date.plusYears(18).isAfter(java.time.LocalDate.now());
            if (minor) {
                var g = request.guardian();
                if (g == null || g.name() == null || g.name().isBlank() || g.name().length() > 150
                    || g.email() == null || !g.email().matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$") || g.email().length() > 255
                    || g.contactNo() == null || !g.contactNo().matches("[0-9]{10,15}")
                    || g.aadhaarNo() == null || !g.aadhaarNo().matches("[0-9]{12}")
                    || !minorAadhaar(request.fields()).matches("[0-9]{12}")
                    || g.uploadedDoc() == null || g.uploadedDoc().isBlank() || g.uploadedDoc().length() > 2800000
                    || !("PARENT".equals(g.relationWithMinor()) || "LEGAL_GUARDIAN".equals(g.relationWithMinor()))
                    || g.dob() == null || java.time.LocalDate.parse(g.dob()).plusYears(18).isAfter(java.time.LocalDate.now()))
                    throw new IllegalArgumentException();
            } else if (request.guardian() != null) throw new IllegalArgumentException();
            return minor;
        } catch (RuntimeException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid date of birth or parent/guardian details.");
        }
    }

    private java.util.UUID upsertIdentityUser(
            ApplicationResponse application,
            String externalUsername,
            String keycloakUsername,
            String keycloakUserId,
            String email,
            Map<String, Object> fields,
            Map<String, Object> verificationStatus,
            String source, boolean minor) {
        try {
            Map<String, Object> attributes = new java.util.LinkedHashMap<>(fields);
            attributes.keySet().removeIf(name -> name.toLowerCase(java.util.Locale.ROOT)
                    .matches(".*(password|secret|token|otp).*"));
            addVerificationAttributes(attributes, verificationStatus);
            UserMigrationUserRequest user = new UserMigrationUserRequest(
                    null,
                    externalUsername,
                    email,
                    stringValue(fields.get("mobile")),
                    stringValue(fields.get("firstName")),
                    stringValue(fields.get("lastName")),
                    "APPLICATION_USER",
                    minor ? "INACTIVE" : "ACTIVE",
                    null,
                    attributes);
            java.util.UUID identityUserId = identityUserRepository.upsertIdentityUser(
                    application,
                    user,
                    keycloakUsername,
                    keycloakUserId,
                    source);
            identityUserRepository.replaceAttributes(identityUserId, attributes);
            return identityUserId;
        } catch (RuntimeException exception) {
            System.err.println("Identity OS user table was not updated: " + exception.getMessage());
            throw exception;
        }
    }

    @SuppressWarnings("unchecked")
    private void addVerificationAttributes(Map<String, Object> attributes, Map<String, Object> verificationStatus) {
        if (verificationStatus == null || verificationStatus.isEmpty()) {
            return;
        }
        verificationStatus.forEach((fieldName, value) -> {
            String normalizedFieldName = fieldName == null ? "" : fieldName.trim().toLowerCase().replaceAll("[^a-z0-9]+", "_");
            if (normalizedFieldName.isBlank()) {
                return;
            }
            boolean verified = false;
            String method = "";
            String verifiedAt = "";
            if (value instanceof Map<?, ?> statusMap) {
                Object verifiedValue = statusMap.get("verified");
                verified = Boolean.TRUE.equals(verifiedValue) || "true".equalsIgnoreCase(String.valueOf(verifiedValue));
                Object methodValue = statusMap.get("method");
                Object verifiedAtValue = statusMap.get("verifiedAt");
                method = methodValue == null ? "" : String.valueOf(methodValue);
                verifiedAt = verifiedAtValue == null ? "" : String.valueOf(verifiedAtValue);
            } else {
                verified = Boolean.TRUE.equals(value) || "true".equalsIgnoreCase(String.valueOf(value));
            }
            attributes.put(normalizedFieldName + "_verified", String.valueOf(verified));
            if (!method.isBlank()) {
                attributes.put(normalizedFieldName + "_verification_method", method);
            }
            if (!verifiedAt.isBlank()) {
                attributes.put(normalizedFieldName + "_verified_at", verifiedAt);
            }
        });
    }

    private String firstPresent(Map<String, Object> fields, String... keys) {
        for (String key : keys) {
            String value = stringValue(fields.get(key));
            if (!value.isBlank()) {
                return value;
            }
        }
        return "";
    }

    private String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value).trim();
    }
}

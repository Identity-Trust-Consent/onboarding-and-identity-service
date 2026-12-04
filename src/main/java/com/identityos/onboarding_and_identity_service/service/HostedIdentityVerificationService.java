package com.identityos.onboarding_and_identity_service.service;

import com.identityos.onboarding_and_identity_service.dto.HostedIdentityOtpRequest;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityOtpResponse;
import com.identityos.onboarding_and_identity_service.dto.HostedIdentityOtpVerifyRequest;
import com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class HostedIdentityVerificationService {
    private static final long OTP_TTL_SECONDS = 300;
    private static final String DUMMY_AADHAAR_OTP = "123456";

    private final JavaMailSender mailSender;
    private final TrustSignalClient trustSignalClient;
    private final String mailFrom;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, OtpEntry> otpStore = new ConcurrentHashMap<>();
    private final Map<String, String> verificationKeyById = new ConcurrentHashMap<>();
    private final Map<String, Instant> lastEmailSentAt = new ConcurrentHashMap<>();
    private final Map<String, Integer> failedAttempts = new ConcurrentHashMap<>();
    private final Map<String, LoginOtpEntry> loginOtps = new ConcurrentHashMap<>();
    @org.springframework.beans.factory.annotation.Autowired
    private com.identityos.onboarding_and_identity_service.repository.IdentityUserRepository identityUsers;
    @org.springframework.beans.factory.annotation.Autowired
    private com.identityos.onboarding_and_identity_service.repository.OrganizationRepository organizations;

    public synchronized HostedIdentityOtpResponse requestLoginOtp(String clientId, String username, String email) {
        if (normalize(clientId).isBlank() || normalize(username).isBlank() || normalize(email).isBlank())
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Unable to verify the supplied account details.");
        var app = organizations.findApplicationByClientId(clientId).orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Unable to verify the supplied account details."));
        var user = identityUsers.findByApplicationAndUsername(app.applicationId(), username == null ? "" : username.trim());
        if (user.isEmpty() || user.get().email() == null || !normalize(user.get().email()).equals(normalize(email)) || !"ACTIVE".equalsIgnoreCase(user.get().status()))
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Unable to verify the supplied account details.");
        var schema = organizations.findApprovedSchemaForClient(clientId, "LOGIN").orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Login configuration unavailable."));
        try {
            if (!LoginMfaPolicy.requiresMfa(new com.fasterxml.jackson.databind.ObjectMapper().readTree(schema.schemaJson())))
                throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Email verification is not enabled for this login.");
        } catch (com.fasterxml.jackson.core.JsonProcessingException ex) { throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Invalid login configuration."); }
        String throttleKey = "login:" + normalize(clientId) + ":" + normalize(username);
        if (!shouldSendEmail(throttleKey)) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS, "Please wait before requesting another OTP.");
        String id = UUID.randomUUID().toString(), otp = generateOtp();
        loginOtps.entrySet().removeIf(e -> e.getValue().expiresAt.isBefore(Instant.now()) || (e.getValue().clientId.equals(normalize(clientId)) && e.getValue().username.equals(normalize(username))));
        loginOtps.put(id, new LoginOtpEntry(normalize(clientId), normalize(username), normalize(email), schema.versionId(), otp, Instant.now().plusSeconds(OTP_TTL_SECONDS)));
        try { sendEmailOtp(email, otp); } catch (RuntimeException ex) { loginOtps.remove(id); throw ex; }
        return new HostedIdentityOtpResponse(true, "Email OTP sent.", false, id);
    }

    public synchronized HostedIdentityOtpResponse verifyLoginOtp(String clientId, String username, String email, String id, String otp) {
        LoginOtpEntry entry = id == null ? null : loginOtps.get(id);
        if (!matches(entry, clientId, username, email) || entry.verified || entry.attempts >= 5) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Invalid or expired verification.");
        if (!java.security.MessageDigest.isEqual(entry.otp.getBytes(java.nio.charset.StandardCharsets.UTF_8), (otp == null ? "" : otp).getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            if (++entry.attempts >= 5) loginOtps.remove(id);
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, "Invalid or expired verification.");
        }
        entry.verified = true;
        return new HostedIdentityOtpResponse(true, "Email verified.", true, id);
    }

    public synchronized void consumeLoginOtp(String clientId, String username, String email, String id, String versionId) {
        LoginOtpEntry entry = id == null ? null : loginOtps.remove(id);
        if (!matches(entry, clientId, username, email) || !entry.verified || !entry.versionId.equals(versionId))
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.UNAUTHORIZED, "Verify the email for this login again.");
    }

    private boolean matches(LoginOtpEntry e, String client, String username, String email) {
        return e != null && e.expiresAt.isAfter(Instant.now()) && e.clientId.equals(normalize(client)) && e.username.equals(normalize(username)) && e.email.equals(normalize(email));
    }
    private static final class LoginOtpEntry {
        final String clientId, username, email, versionId, otp; final Instant expiresAt; int attempts; boolean verified;
        LoginOtpEntry(String clientId, String username, String email, String versionId, String otp, Instant expiresAt) {
            this.clientId=clientId; this.username=username; this.email=email; this.versionId=versionId; this.otp=otp; this.expiresAt=expiresAt;
        }
    }

    public HostedIdentityVerificationService(
            JavaMailSender mailSender,
            TrustSignalClient trustSignalClient,
            @Value("${organization-registration.mail.from}") String mailFrom) {
        this.mailSender = mailSender;
        this.trustSignalClient = trustSignalClient;
        this.mailFrom = mailFrom;
    }

    public HostedIdentityOtpResponse requestOtp(HostedIdentityOtpRequest request) {
        String fieldType = normalize(request.fieldType());
        String fieldName = normalize(request.fieldName());
        String key = key(request.clientId(), canonicalFieldName(request.fieldName(), request.fieldType()), request.value());

        if ("email".equals(fieldType) || "email".equals(fieldName)) {
            OtpEntry entry = reusableOtp(key, true);
            String verificationId = verificationIdFor(key, entry);
            String otp = entry.otp();
            otpStore.put(key, entry);
            recordOtpSignal(request, "OTP_REQUESTED", "SUCCESS");
            if (shouldSendEmail(key)) {
                sendEmailOtp(request.value(), otp);
                return new HostedIdentityOtpResponse(true, "Email OTP sent.", false, verificationId);
            }
            return new HostedIdentityOtpResponse(true, "OTP already sent. Please use the latest code from Mailpit.", false, verificationId);
        }

        if (isAadhaar(fieldType) || isAadhaar(fieldName)) {
            OtpEntry entry = reusableOtp(key, false);
            String verificationId = verificationIdFor(key, entry);
            recordOtpSignal(request, "OTP_REQUESTED", "SUCCESS");
            return new HostedIdentityOtpResponse(true, "Aadhaar dummy OTP generated. Use 123456.", false, verificationId);
        }

        OtpEntry entry = reusableOtp(key, false);
        String verificationId = verificationIdFor(key, entry);
        recordOtpSignal(request, "OTP_REQUESTED", "SUCCESS");
        return new HostedIdentityOtpResponse(true, "Dummy OTP generated. Use 123456.", false, verificationId);
    }

    public HostedIdentityOtpResponse verifyOtp(HostedIdentityOtpVerifyRequest request) {
        String key = keyForVerification(request);
        OtpEntry entry = otpStore.get(key);
        if (entry == null) {
            recordVerificationSignal(request, false);
            return new HostedIdentityOtpResponse(false, "Generate OTP again.", false, request.verificationId());
        }
        if (entry.expiresAt().isBefore(Instant.now())) {
            otpStore.remove(key);
            removeVerificationId(request.verificationId());
            recordVerificationSignal(request, false);
            return new HostedIdentityOtpResponse(false, "OTP expired. Generate OTP again.", false, request.verificationId());
        }
        if (!entry.otp().equals(request.otp())) {
            if (failedAttempts.merge(key, 1, Integer::sum) >= 5) {
                otpStore.remove(key);
                removeVerificationId(entry.verificationId());
                failedAttempts.remove(key);
            }
            recordVerificationSignal(request, false);
            return new HostedIdentityOtpResponse(false, "Invalid OTP.", false, request.verificationId());
        }
        otpStore.remove(key);
        failedAttempts.remove(key);
        lastEmailSentAt.remove(key);
        removeVerificationId(entry.verificationId());
        recordVerificationSignal(request, true);
        return new HostedIdentityOtpResponse(true, "Verification completed.", true, request.verificationId());
    }

    private void recordOtpSignal(HostedIdentityOtpRequest request, String signalType, String outcome) {
        trustSignalClient.record(
                normalize(request.value()),
                null,
                request.clientId(),
                signalType,
                outcome,
                Map.of(
                        "fieldName", request.fieldName(),
                        "fieldType", request.fieldType()));
    }

    private void recordVerificationSignal(HostedIdentityOtpVerifyRequest request, boolean verified) {
        String canonicalFieldName = canonicalFieldName(request.fieldName(), request.fieldName());
        trustSignalClient.record(
                normalize(request.value()),
                null,
                request.clientId(),
                verified ? "OTP_VERIFIED" : "OTP_FAILED",
                verified ? "SUCCESS" : "FAILED",
                Map.of("fieldName", request.fieldName()));
        if (!verified) {
            return;
        }
        String signalType = switch (canonicalFieldName) {
            case "email" -> "EMAIL_VERIFIED";
            case "mobile" -> "MOBILE_VERIFIED";
            case "aadhaar" -> "AADHAAR_VERIFIED";
            default -> "IDENTITY_FIELD_VERIFIED";
        };
        trustSignalClient.record(
                normalize(request.value()),
                null,
                request.clientId(),
                signalType,
                "SUCCESS",
                Map.of("fieldName", request.fieldName()));
    }

    private void sendEmailOtp(String email, String otp) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailFrom);
        message.setTo(email);
        message.setSubject("Identity OS email verification OTP");
        message.setText("""
                Your Identity OS verification code is:

                %s

                This code expires in 5 minutes.
                """.formatted(otp));
        mailSender.send(message);
    }

    private String generateOtp() {
        return String.valueOf(100000 + secureRandom.nextInt(900000));
    }

    private boolean shouldSendEmail(String key) {
        Instant now = Instant.now();
        Instant lastSentAt = lastEmailSentAt.get(key);
        if (lastSentAt != null && lastSentAt.plusSeconds(10).isAfter(now)) {
            return false;
        }
        lastEmailSentAt.put(key, now);
        return true;
    }

    private OtpEntry reusableOtp(String key, boolean randomOtp) {
        OtpEntry existing = otpStore.get(key);
        if (existing != null && existing.expiresAt().isAfter(Instant.now())) {
            return existing;
        }
        String otp = randomOtp ? generateOtp() : DUMMY_AADHAAR_OTP;
        OtpEntry entry = new OtpEntry(otp, Instant.now().plusSeconds(OTP_TTL_SECONDS), UUID.randomUUID().toString());
        failedAttempts.remove(key);
        otpStore.put(key, entry);
        verificationKeyById.put(entry.verificationId(), key);
        return entry;
    }

    private String verificationIdFor(String key, OtpEntry entry) {
        verificationKeyById.put(entry.verificationId(), key);
        return entry.verificationId();
    }

    private String keyForVerification(HostedIdentityOtpVerifyRequest request) {
        if (request.verificationId() != null && !request.verificationId().isBlank()) {
            String key = verificationKeyById.get(request.verificationId());
            if (key != null && key.startsWith(normalize(request.clientId()) + ":")
                    && key.endsWith(":" + normalize(request.value()))) {
                return key;
            }
            return "invalid-verification-id";
        }
        return key(request.clientId(), canonicalFieldName(request.fieldName(), request.fieldName()), request.value());
    }

    private void removeVerificationId(String verificationId) {
        if (verificationId != null && !verificationId.isBlank()) {
            verificationKeyById.remove(verificationId);
        }
    }

    private String key(String clientId, String fieldName, String value) {
        return normalize(clientId) + ":" + normalize(fieldName) + ":" + normalize(value);
    }

    private boolean isAadhaar(String value) {
        return "aadhaar".equals(value) || "aadhar".equals(value);
    }

    private String canonicalFieldName(String fieldName, String fieldType) {
        String normalizedName = normalize(fieldName);
        String normalizedType = normalize(fieldType);
        if ("email".equals(normalizedType) || "email".equals(normalizedName)) {
            return "email";
        }
        if (isAadhaar(normalizedType) || isAadhaar(normalizedName)) {
            return "aadhaar";
        }
        if ("phone".equals(normalizedType)
                || "mobile".equals(normalizedType)
                || "phone".equals(normalizedName)
                || "phone_number".equals(normalizedName)
                || "mobile".equals(normalizedName)
                || "mobile_number".equals(normalizedName)) {
            return "mobile";
        }
        return normalizedName;
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private record OtpEntry(String otp, Instant expiresAt, String verificationId) {
    }
}

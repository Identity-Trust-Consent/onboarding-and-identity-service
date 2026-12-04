package com.identityos.onboarding_and_identity_service.service;

import com.identityos.onboarding_and_identity_service.client.KeycloakAdminClient;
import com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient;
import com.identityos.onboarding_and_identity_service.dto.*;
import com.identityos.onboarding_and_identity_service.repository.*;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.web.server.ResponseStatusException;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class HostedMfaLoginSafetyTests {
  @Test void publishedMfaCannotFallBackToPasswordOnly() {
    var organizations=mock(OrganizationRepository.class);
    var users=mock(IdentityUserRepository.class);
    var keycloak=mock(KeycloakAdminClient.class);
    var app=mock(ApplicationResponse.class);
    when(app.status()).thenReturn("ACTIVE");
    when(organizations.findApplicationByClientId("app")).thenReturn(Optional.of(app));
    var schema=mock(IdentitySchemaVersionResponse.class);
    when(schema.schemaJson()).thenReturn("{\"mfa\":true}");
    when(organizations.findApprovedSchemaForClient("app","LOGIN")).thenReturn(Optional.of(schema));
    var service=new HostedIdentityService(organizations,users,keycloak,mock(OnboardingAuditService.class),mock(TrustSignalClient.class),mock(JavaMailSender.class),"test@example.test","http://localhost:9091/");
    var request=new HostedIdentityLoginRequest("app",null,Map.of("username","user","password","password"));
    var error=assertThrows(ResponseStatusException.class,()->service.login(request));
    assertEquals(503,error.getStatusCode().value());
    verify(keycloak,never()).authenticateApplicationUser(anyString(),anyString());
  }

  @Test void passwordAndEmailOtpCannotFallBackWhenLegacyMfaFlagIsFalse() {
    var organizations=mock(OrganizationRepository.class);
    var users=mock(IdentityUserRepository.class);
    var keycloak=mock(KeycloakAdminClient.class);
    var app=mock(ApplicationResponse.class);
    when(app.status()).thenReturn("ACTIVE");
    when(organizations.findApplicationByClientId("app")).thenReturn(Optional.of(app));
    var schema=mock(IdentitySchemaVersionResponse.class);
    when(schema.schemaJson()).thenReturn("{\"mfa\":false,\"authenticationMethods\":[\"PASSWORD\",\"EMAIL_OTP\"]}");
    when(organizations.findApprovedSchemaForClient("app","LOGIN")).thenReturn(Optional.of(schema));
    var service=new HostedIdentityService(organizations,users,keycloak,mock(OnboardingAuditService.class),mock(TrustSignalClient.class),mock(JavaMailSender.class),"test@example.test","http://localhost:9091/");
    var request=new HostedIdentityLoginRequest("app",null,Map.of("username","user","password","password"));
    var error=assertThrows(ResponseStatusException.class,()->service.login(request));
    assertEquals(503,error.getStatusCode().value());
    verify(keycloak,never()).authenticateApplicationUser(anyString(),anyString());
  }

  @Test void wrongPasswordAfterEmailOtpDoesNotRecordMfa() {
    var organizations=mock(OrganizationRepository.class); var users=mock(IdentityUserRepository.class);
    var keycloak=mock(KeycloakAdminClient.class); var trust=mock(TrustSignalClient.class);
    var verification=mock(HostedIdentityVerificationService.class); var app=mock(ApplicationResponse.class);
    when(app.status()).thenReturn("ACTIVE"); when(app.applicationId()).thenReturn("app");
    when(organizations.findApplicationByClientId("app")).thenReturn(Optional.of(app));
    var schema=mock(IdentitySchemaVersionResponse.class);
    when(schema.schemaJson()).thenReturn("{\"mfa\":true,\"authenticationMethods\":[\"PASSWORD\",\"EMAIL_OTP\"]}");
    when(schema.versionId()).thenReturn("version");
    when(organizations.findApprovedSchemaForClient("app","LOGIN")).thenReturn(Optional.of(schema));
    when(users.findByApplicationAndUsername("app","user")).thenReturn(Optional.empty());
    when(keycloak.authenticateApplicationUser(anyString(),anyString())).thenThrow(org.springframework.web.client.HttpClientErrorException.create(org.springframework.http.HttpStatus.UNAUTHORIZED,"unauthorized",org.springframework.http.HttpHeaders.EMPTY,null,null));
    var service=new HostedIdentityService(organizations,users,keycloak,mock(OnboardingAuditService.class),trust,mock(JavaMailSender.class),"test@example.test","http://localhost:9091/");
    org.springframework.test.util.ReflectionTestUtils.setField(service,"loginVerification",verification);
    var request=new HostedIdentityLoginRequest("app",null,Map.of("username","user","password","wrong","email","user@example.test","emailVerificationId","proof"));
    assertThrows(ResponseStatusException.class,()->service.login(request));
    verify(verification).consumeLoginOtp("app","user","user@example.test","proof","version");
    verify(trust,never()).recordLogin(anyString(),any(),any(),any(),anyBoolean());
  }
}

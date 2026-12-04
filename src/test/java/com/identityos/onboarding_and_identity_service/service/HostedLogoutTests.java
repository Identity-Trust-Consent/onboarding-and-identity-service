package com.identityos.onboarding_and_identity_service.service;

import com.identityos.onboarding_and_identity_service.client.AuthenticationClient;
import com.identityos.onboarding_and_identity_service.controller.OnboardingController;
import com.identityos.onboarding_and_identity_service.repository.*;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.ResponseStatusException;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class HostedLogoutTests {
  @Test void acceptsOnlyTheSessionInAHostedUserToken() {
    var service=mock(HostedIdentityService.class);
    var controller=new OnboardingController(mock(AuthenticationClient.class),service,mock(HostedIdentityVerificationService.class),
      mock(IdentityUserMigrationService.class),mock(IdentityUserRepository.class),mock(OrganizationRegistrationService.class),
      mock(OrganizationRepository.class),mock(OnboardingAuditService.class));
    var jwt=Jwt.withTokenValue("test").header("alg","RS256").subject("user").claim("azp","identity-os-app-users").claim("sid","session-1").build();
    assertEquals(204,controller.logoutHostedIdentity(jwt).getStatusCode().value());
    verify(service).endUserSession("session-1");
    assertThrows(ResponseStatusException.class,()->controller.logoutHostedIdentity(null));
    var other=Jwt.withTokenValue("test").header("alg","RS256").subject("user").claim("azp","other-client").claim("sid","session-2").build();
    assertThrows(ResponseStatusException.class,()->controller.logoutHostedIdentity(other));
    verifyNoMoreInteractions(service);
  }
}

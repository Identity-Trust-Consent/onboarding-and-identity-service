package com.identityos.onboarding_and_identity_service.service;

import com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient;
import com.identityos.onboarding_and_identity_service.dto.*;
import com.identityos.onboarding_and_identity_service.repository.*;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class HostedLoginEmailOtpTests {
  @Test void verifiedCodeIsBoundToUserAndVersionAndConsumedOnce() {
    var mail=mock(JavaMailSender.class); var users=mock(IdentityUserRepository.class); var organizations=mock(OrganizationRepository.class);
    var app=mock(ApplicationResponse.class); when(app.applicationId()).thenReturn("app");
    when(organizations.findApplicationByClientId("app")).thenReturn(Optional.of(app));
    var user=mock(IdentityUserResponse.class); when(user.email()).thenReturn("user@example.test"); when(user.status()).thenReturn("ACTIVE");
    when(users.findByApplicationAndUsername("app","alice")).thenReturn(Optional.of(user));
    var schema=mock(IdentitySchemaVersionResponse.class); when(schema.schemaJson()).thenReturn("{\"authenticationMethods\":[\"PASSWORD\",\"EMAIL_OTP\"]}"); when(schema.versionId()).thenReturn("v1");
    when(organizations.findApprovedSchemaForClient("app","LOGIN")).thenReturn(Optional.of(schema));
    var service=new HostedIdentityVerificationService(mail,mock(TrustSignalClient.class),"test@example.test");
    ReflectionTestUtils.setField(service,"identityUsers",users); ReflectionTestUtils.setField(service,"organizations",organizations);
    assertThrows(ResponseStatusException.class,()->service.requestLoginOtp("app","alice","other@example.test"));
    String id=service.requestLoginOtp("app","alice","user@example.test").verificationId();
    var captured=org.mockito.ArgumentCaptor.forClass(SimpleMailMessage.class); verify(mail).send(captured.capture());
    var matcher=java.util.regex.Pattern.compile("\\b[0-9]{6}\\b").matcher(captured.getValue().getText()); assertTrue(matcher.find()); String otp=matcher.group();
    assertThrows(ResponseStatusException.class,()->service.verifyLoginOtp("app","bob","user@example.test",id,otp));
    assertThrows(ResponseStatusException.class,()->service.verifyLoginOtp("app","alice","user@example.test",id,"bad"));
    assertTrue(service.verifyLoginOtp("app","alice","user@example.test",id,otp).verified());
    service.consumeLoginOtp("app","alice","user@example.test",id,"v1");
    assertThrows(ResponseStatusException.class,()->service.consumeLoginOtp("app","alice","user@example.test",id,"v1"));
  }
}

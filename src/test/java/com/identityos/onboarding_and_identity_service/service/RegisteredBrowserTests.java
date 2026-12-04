package com.identityos.onboarding_and_identity_service.service;

import com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient;
import com.identityos.onboarding_and_identity_service.controller.RegisteredBrowserController;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class RegisteredBrowserTests {
  @Test void rememberSendsOnlyAnHttpOnlyCookieAndSessionScopedEvidence() {
    var service=mock(RegisteredBrowserService.class); var trust=mock(TrustSignalClient.class);
    var context=new RegisteredBrowserService.Context("org","app","subject","session");
    var jwt=Jwt.withTokenValue("token").header("alg","RS256").subject("subject").claim("sid","session").build();
    var request=new MockHttpServletRequest();request.setSecure(true);
    when(service.context(jwt,"app")).thenReturn(context);
    when(service.remember(context,null,"Chrome")).thenReturn(new RegisteredBrowserService.BrowserResult(true,"SUCCESS","secret"));
    var response=new RegisteredBrowserController(service,trust).remember(jwt,Map.of("clientId","app","displayName","Chrome"),request);
    String cookie=response.getHeaders().getFirst("Set-Cookie");
    assertNotNull(cookie); assertTrue(cookie.contains("HttpOnly")); assertTrue(cookie.contains("Secure"));
    assertFalse(response.getBody().containsKey("credential"));
    verify(trust).recordBrowser("token","org","app","subject",true,"SUCCESS");
  }

  @Test void aUserCannotSelectAnotherSessionOrSubjectInTheBody() {
    var service=mock(RegisteredBrowserService.class); var trust=mock(TrustSignalClient.class);
    var jwt=Jwt.withTokenValue("token").header("alg","RS256").subject("subject").claim("sid","session").build();
    var context=new RegisteredBrowserService.Context("org","app","subject","session");
    when(service.context(jwt,"app")).thenReturn(context);
    when(service.check(context,null)).thenReturn(new RegisteredBrowserService.BrowserResult(false,"UNAVAILABLE",null));
    new RegisteredBrowserController(service,trust).check(jwt,Map.of("clientId","app","subjectId","other","sessionId","other"),new MockHttpServletRequest());
    verify(trust).recordBrowser("token","org","app","subject",false,"UNAVAILABLE");
  }
}

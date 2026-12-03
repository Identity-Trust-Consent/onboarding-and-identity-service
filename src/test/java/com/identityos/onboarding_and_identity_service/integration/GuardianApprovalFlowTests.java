package com.identityos.onboarding_and_identity_service.integration;

import com.identityos.onboarding_and_identity_service.client.KeycloakAdminClient;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class GuardianApprovalFlowTests {
 @Test void selfHistoryUsesOnlyTheSignedInAccountIdentifiers() throws Exception {
  var requests=new ArrayList<String>();
  var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
  server.createContext("/",exchange->{
   requests.add(new String(exchange.getRequestBody().readAllBytes(),StandardCharsets.UTF_8));
   byte[] response="[]".getBytes(StandardCharsets.UTF_8);
   exchange.getResponseHeaders().set("Content-Type","application/json");exchange.sendResponseHeaders(200,response.length);exchange.getResponseBody().write(response);exchange.close();
  });server.start();
  try {
   var db=mock(JdbcTemplate.class);
   when(db.queryForList(anyString(),any(Object[].class))).thenReturn(List.of(Map.of("email","parent@example.test","username","parent")));
   var service=new GuardianApprovalController(db,mock(JavaMailSender.class),mock(KeycloakAdminClient.class),"http://127.0.0.1:"+server.getAddress().getPort(),"template","01234567890123456789012345678901","no-reply@example.test");
   var jwt=Jwt.withTokenValue("token").header("alg","none").subject("parent-id").claim("application_id","app").issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
   assertEquals(Map.of("notices",List.of()),service.selfGiven("app",jwt));
   assertEquals(2,requests.size());
   assertTrue(requests.stream().anyMatch(body->body.contains("parent@example.test")));
   assertTrue(requests.stream().anyMatch(body->body.contains("parent-id")));
   assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.selfGiven("other-app",jwt));
   assertEquals(2,requests.size());
  } finally {server.stop(0);}
 }
 @Test void guardianMustProveMailboxBeforeAcceptingNoticeAndActivation() throws Exception {
  var server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
  server.createContext("/",exchange->{
   String path=exchange.getRequestURI().getPath();
   String requestBody=new String(exchange.getRequestBody().readAllBytes(),StandardCharsets.UTF_8);
   String response=path.endsWith("mailbox-verification")?"{\"reference\":\"ref\"}":path.endsWith("decision")?(requestBody.contains("rejected")?"{\"consentStatus\":\"rejected\"}":"{\"consentStatus\":\"accepted\"}"):"{\"id\":\"notice\",\"token\":\"token\",\"activities\":[]}";
   byte[] bytes=response.getBytes(StandardCharsets.UTF_8);exchange.getResponseHeaders().set("Content-Type","application/json");exchange.sendResponseHeaders(200,bytes.length);exchange.getResponseBody().write(bytes);exchange.close();
  });server.start();
  try {
   JdbcTemplate db=mock(JdbcTemplate.class);JavaMailSender mail=mock(JavaMailSender.class);KeycloakAdminClient keycloak=mock(KeycloakAdminClient.class);
   var guardian=new HashMap<String,Object>();guardian.put("id",1L);guardian.put("name","Parent");guardian.put("email","parent@example.test");guardian.put("contact_no","9999999999");guardian.put("dob",java.sql.Date.valueOf("1985-01-01"));guardian.put("relation_with_minor","PARENT");guardian.put("minor_id",UUID.randomUUID());guardian.put("username","child");guardian.put("minor_dob","2015-01-01");guardian.put("keycloak_user_id","child-keycloak");
   when(db.queryForList(anyString(),any(Object[].class))).thenAnswer(inv->{String sql=inv.getArgument(0);return sql.startsWith("select iu.email")?List.of(Map.of("email","parent@example.test","date_of_birth","1985-01-01")):List.of(guardian);});
   when(db.update(anyString(),any(Object[].class))).thenReturn(1);
   var service=new GuardianApprovalController(db,mail,keycloak,"http://127.0.0.1:"+server.getAddress().getPort(),"template","01234567890123456789012345678901","no-reply@example.test");
   var jwt=Jwt.withTokenValue("token").header("alg","none").subject("parent-id").claim("application_id","app").issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
   assertThrows(Exception.class,()->service.notice("app",1,jwt,new GuardianApprovalController.CodeRequest("123456")));
   assertThrows(Exception.class,()->service.accept("app",1,jwt,new GuardianApprovalController.DecisionRequest(List.of(7),true)));
   verifyNoInteractions(keycloak);
   service.sendCode("app",1,jwt);var captured=ArgumentCaptor.forClass(SimpleMailMessage.class);verify(mail).send(captured.capture());
   var matcher=java.util.regex.Pattern.compile("\\b[0-9]{6}\\b").matcher(captured.getValue().getText());assertTrue(matcher.find());
   String code=matcher.group();
   String wrongCode=code.equals("000000")?"000001":"000000";
   assertThrows(Exception.class,()->service.notice("app",1,jwt,new GuardianApprovalController.CodeRequest(wrongCode)));
   verifyNoInteractions(keycloak);
   @SuppressWarnings("unchecked") var result=(Map<String,Object>)service.notice("app",1,jwt,new GuardianApprovalController.CodeRequest(code));
   @SuppressWarnings("unchecked") var savedGuardian=(Map<String,Object>)result.get("guardian");
   assertEquals("Parent",savedGuardian.get("name"));
   assertEquals("parent@example.test",savedGuardian.get("email"));
   assertEquals("9999999999",savedGuardian.get("mobile"));
   assertEquals("1985-01-01",savedGuardian.get("dateOfBirth"));
   assertEquals("parent",savedGuardian.get("relationship"));
   assertFalse(result.containsKey("token"));
   service.decline("app",1,jwt);
   verifyNoInteractions(keycloak);
   service.sendCode("app",1,jwt);
   var capturedAgain=ArgumentCaptor.forClass(SimpleMailMessage.class);verify(mail,times(2)).send(capturedAgain.capture());
   var secondMatcher=java.util.regex.Pattern.compile("\\b[0-9]{6}\\b").matcher(capturedAgain.getAllValues().get(1).getText());
   assertTrue(secondMatcher.find());
   service.notice("app",1,jwt,new GuardianApprovalController.CodeRequest(secondMatcher.group()));
   assertThrows(Exception.class,()->service.accept("app",1,jwt,new GuardianApprovalController.DecisionRequest(List.of(7),false)));
   verifyNoInteractions(keycloak);
   TransactionSynchronizationManager.initSynchronization();
   try {service.accept("app",1,jwt,new GuardianApprovalController.DecisionRequest(List.of(7),true));}
   finally {TransactionSynchronizationManager.clearSynchronization();}
   verify(keycloak).setUserEnabled("child-keycloak",true);
   verify(db).update(contains("update identity_users set status='ACTIVE'"),any(Object.class));
  } finally {server.stop(0);}
 }
 @Test void onlyAdultsCanAccessGuardianRequests() {
  var today=java.time.LocalDate.now(java.time.ZoneId.of("Asia/Kolkata"));
  assertTrue(GuardianApprovalController.isAdult(today.minusYears(18).toString(),today));
  assertFalse(GuardianApprovalController.isAdult(today.minusYears(18).plusDays(1).toString(),today));
  assertFalse(GuardianApprovalController.isAdult("",today));
  assertFalse(GuardianApprovalController.isAdult("invalid",today));
  JdbcTemplate db=mock(JdbcTemplate.class);
  var service=new GuardianApprovalController(db,mock(JavaMailSender.class),mock(KeycloakAdminClient.class),"http://localhost:8088","template","01234567890123456789012345678901","no-reply@example.test");
  var jwt=Jwt.withTokenValue("token").header("alg","none").subject("user").claim("application_id","app").issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
  when(db.queryForList(anyString(),any(Object[].class))).thenReturn(List.of(Map.of("email","parent@example.test","date_of_birth",today.minusYears(17).toString())));
  assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.list("app",jwt));
  assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.eligibility("app",jwt));
  assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.given("app",jwt));
  assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.sendCode("app",1,jwt));
  verify(db,never()).queryForObject(anyString(),eq(Boolean.class),any(Object[].class));
 }
 @Test void eligibilityRequiresMatchingGuardianEmail() {
  JdbcTemplate db=mock(JdbcTemplate.class);
  var service=new GuardianApprovalController(db,mock(JavaMailSender.class),mock(KeycloakAdminClient.class),"http://localhost:8088","template","01234567890123456789012345678901","no-reply@example.test");
  var jwt=Jwt.withTokenValue("token").header("alg","none").subject("user").claim("application_id","app").issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
  when(db.queryForList(anyString(),any(Object[].class))).thenReturn(List.of(Map.of("email","parent@example.test","date_of_birth","1980-01-01")));
  when(db.queryForObject(anyString(),eq(Boolean.class),eq("app"),eq("parent@example.test"))).thenReturn(true,false);
  assertEquals(Map.of("eligible",true),service.eligibility("app",jwt));
  assertEquals(Map.of("eligible",false),service.eligibility("app",jwt));
  verify(db,times(2)).queryForObject(contains("pg.verification_status='PENDING'"),eq(Boolean.class),eq("app"),eq("parent@example.test"));
 }
 @Test void profileCompletionCannotReactivateAnInactiveMinor() {
  var organizations=mock(com.identityos.onboarding_and_identity_service.repository.OrganizationRepository.class);
  var users=mock(com.identityos.onboarding_and_identity_service.repository.IdentityUserRepository.class);
  var app=mock(com.identityos.onboarding_and_identity_service.dto.ApplicationResponse.class);
  when(app.status()).thenReturn("ACTIVE");when(app.applicationId()).thenReturn("app");
  when(organizations.findApplicationByClientId("app")).thenReturn(Optional.of(app));
  var user=mock(com.identityos.onboarding_and_identity_service.dto.IdentityUserResponse.class);when(user.status()).thenReturn("INACTIVE");
  when(users.findByApplicationAndUsername("app","child")).thenReturn(Optional.of(user));
  var service=new com.identityos.onboarding_and_identity_service.service.HostedIdentityService(organizations,users,mock(KeycloakAdminClient.class),
      mock(com.identityos.onboarding_and_identity_service.service.OnboardingAuditService.class),
      mock(com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient.class),mock(JavaMailSender.class),"no-reply@example.test","http://localhost:9091/");
  assertThrows(org.springframework.web.server.ResponseStatusException.class,()->service.completeProfile(
      new com.identityos.onboarding_and_identity_service.dto.HostedIdentityProfileCompleteRequest("app","child",Map.of(),Map.of())));
  verify(users,never()).upsertIdentityUser(any(),any(),any(),any(),any());
 }
 @Test void notificationFailureAfterCommitDoesNotTurnRegistrationIntoFailure() {
  var organizations=mock(com.identityos.onboarding_and_identity_service.repository.OrganizationRepository.class);
  var users=mock(com.identityos.onboarding_and_identity_service.repository.IdentityUserRepository.class);
  var keycloak=mock(KeycloakAdminClient.class); var mail=mock(JavaMailSender.class);
  var app=mock(com.identityos.onboarding_and_identity_service.dto.ApplicationResponse.class);
  when(app.status()).thenReturn("ACTIVE");when(app.applicationId()).thenReturn("app");when(app.applicationName()).thenReturn("Application");
  when(organizations.findApplicationByClientId("app")).thenReturn(Optional.of(app));
  when(organizations.findApprovedSchemaForClient("app","REGISTRATION")).thenReturn(Optional.empty());
  when(keycloak.createApplicationUser(anyString(),anyString(),anyString(),anyString(),any(),anyString(),anyString(),anyMap(),eq(false))).thenReturn("keycloak-id");
  var id=UUID.randomUUID();when(users.upsertIdentityUser(any(),any(),anyString(),anyString(),anyString())).thenReturn(id);
  doThrow(new IllegalStateException("notification failure")).when(mail).send(any(SimpleMailMessage.class));
  var service=new com.identityos.onboarding_and_identity_service.service.HostedIdentityService(organizations,users,keycloak,
      mock(com.identityos.onboarding_and_identity_service.service.OnboardingAuditService.class),
      mock(com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient.class),mail,"no-reply@example.test","http://localhost:9091/");
  var guardian=new com.identityos.onboarding_and_identity_service.dto.GuardianDetails("Parent","parent@example.test","9999999999","123456789012","123456789013","document","1980-01-01","PARENT");
  var request=new com.identityos.onboarding_and_identity_service.dto.HostedIdentityRegisterRequest("app",null,
      Map.of("username","child","password","password","email","child@example.test","dob","2015-01-01","aadhar","123456789099"),Map.of(),guardian);
  TransactionSynchronizationManager.initSynchronization();
  try {
    assertTrue(service.register(request).success());
    assertDoesNotThrow(()->TransactionSynchronizationManager.getSynchronizations().forEach(sync->sync.afterCommit()));
    verify(users).insertGuardian(id,guardian,"123456789099");
  } finally {TransactionSynchronizationManager.clearSynchronization();}
 }
}

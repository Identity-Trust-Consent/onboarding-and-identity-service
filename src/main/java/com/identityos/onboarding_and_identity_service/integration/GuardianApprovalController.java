package com.identityos.onboarding_and_identity_service.integration;

import com.identityos.onboarding_and_identity_service.client.KeycloakAdminClient;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/integration/applications/{app}/guardian-consents")
public class GuardianApprovalController {
  private final JdbcTemplate db; private final JavaMailSender mail; private final KeycloakAdminClient keycloak;
  private final RestClient consent; private final String template, secret, from;
  private final SecureRandom random = new SecureRandom();
  private final Map<String, Challenge> challenges = new ConcurrentHashMap<>();
  private final Map<String, Notice> notices = new ConcurrentHashMap<>();
  private record Challenge(String code, Instant expires, int failures) {}
  private record Notice(String id, String token) {}
  public record CodeRequest(String code) {}
  public record DecisionRequest(List<Integer> selectedRuleIds, boolean declaration) {}
  public GuardianApprovalController(JdbcTemplate db, JavaMailSender mail, KeycloakAdminClient keycloak,
      @Value("${integration.consent-url:http://localhost:8088}") String url,
      @Value("${identity-os.guardian.template-code:${CONSENT_NOTICE_TEMPLATE_CODE:}}") String template,
      @Value("${identity-os.guardian.service-secret:${GUARDIAN_CONSENT_SERVICE_SECRET:}}") String secret,
      @Value("${organization-registration.mail.from}") String from) {
    this.db=db;this.mail=mail;this.keycloak=keycloak;this.consent=RestClient.create(url);this.template=template;this.secret=secret;this.from=from;
  }
  private String actor(String app, Jwt jwt) {
    if (jwt==null || !app.equals(jwt.getClaimAsString("application_id"))) throw denied();
    var rows=db.queryForList("""
      select iu.email, (select coalesce(to_jsonb(a)->>'attribute_value',to_jsonb(a)->>'value')
        from identity_user_attributes a where a.identity_user_id=iu.id
        and lower(regexp_replace(a.attribute_name,'[^A-Za-z0-9]','','g')) in ('dateofbirth','dob','birthdate')
        order by case when a.attribute_name='date_of_birth' then 0 else 1 end limit 1) as date_of_birth
      from identity_users iu where iu.application_public_id=? and iu.keycloak_user_id=? and iu.status='ACTIVE'
      """,app,jwt.getSubject());
    if(rows.size()!=1 || rows.get(0).get("email")==null ||
        !isAdult(Objects.toString(rows.get(0).get("date_of_birth"),""),LocalDate.now(ZoneId.of("Asia/Kolkata")))) throw denied();
    return rows.get(0).get("email").toString();
  }
  @GetMapping("/self-given") public Object selfGiven(@PathVariable String app,@AuthenticationPrincipal Jwt jwt) {
    if(jwt==null || !app.equals(jwt.getClaimAsString("application_id"))) throw denied();
    var rows=db.queryForList("select email,username from identity_users where application_public_id=? and keycloak_user_id=? and status='ACTIVE'",app,jwt.getSubject());
    if(rows.size()!=1) throw denied();
    if(secret.length()<32) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Consent service is not configured.");
    String principal=Objects.toString(rows.get(0).get("email"),"");
    if(principal.isBlank()) principal=Objects.toString(rows.get(0).get("username"),"");
    if(principal.isBlank()) throw denied();
    var result=new ArrayList<Map<String,Object>>();
    for(String identifier:new LinkedHashSet<>(List.of(principal,jwt.getSubject()))) {
      @SuppressWarnings("unchecked") List<Map<String,Object>> history=consent.post().uri("/api/v1/consent/registration-notices/self-history")
        .header("X-Guardian-Service-Secret",secret).body(Map.of("clientId",app,"dataPrincipalId",identifier))
        .retrieve().body(List.class);
      if(history!=null) result.addAll(history);
    }
    return Map.of("notices",result);
  }
  static boolean isAdult(String dob, LocalDate today) {
    try { return !LocalDate.parse(dob).plusYears(18).isAfter(today); }
    catch (java.time.DateTimeException | NullPointerException e) { return false; }
  }
  private Map<String,Object> guardian(String app, Jwt jwt, long id) {
    String email=actor(app,jwt);
    var rows=db.queryForList("""
      select pg.id,pg.name,pg.email,pg.contact_no,pg.dob,pg.relation_with_minor,pg.minor_id,
             iu.username,iu.email as minor_email,iu.keycloak_user_id,
             (select coalesce(to_jsonb(a)->>'attribute_value',to_jsonb(a)->>'value') from identity_user_attributes a where a.identity_user_id=iu.id and a.attribute_name='date_of_birth' limit 1) as minor_dob
      from parent_guardian pg join identity_users iu on iu.id=pg.minor_id
      where pg.id=? and iu.application_public_id=? and lower(pg.email)=lower(?) and pg.verification_status='PENDING' and iu.status='INACTIVE'
      """,id,app,email);
    if(rows.size()!=1) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Consent request not found.");
    return rows.get(0);
  }
  private String key(String app,Jwt jwt,long id) {return app+":"+jwt.getSubject()+":"+id;}
  private ResponseStatusException denied() {return new ResponseStatusException(HttpStatus.FORBIDDEN,"Access denied.");}
  @GetMapping("/eligibility") public Object eligibility(@PathVariable String app,@AuthenticationPrincipal Jwt jwt) {
    String email=actor(app,jwt);
    Boolean linked=db.queryForObject("""
      select exists(select 1 from parent_guardian pg join identity_users iu on iu.id=pg.minor_id
        where iu.application_public_id=? and lower(pg.email)=lower(?) and pg.verification_status='PENDING' and iu.status='INACTIVE')
      """,Boolean.class,app,email);
    return Map.of("eligible",Boolean.TRUE.equals(linked));
  }
  @GetMapping("/given") public Object given(@PathVariable String app,@AuthenticationPrincipal Jwt jwt) {
    String email=actor(app,jwt);
    if(secret.length()<32) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Guardian consent service is not configured.");
    var children=db.queryForList("""
      select iu.username as minor_name, coalesce(nullif(iu.email,''),iu.username) as minor_principal
      from parent_guardian pg join identity_users iu on iu.id=pg.minor_id
      where iu.application_public_id=? and lower(pg.email)=lower(?) and pg.verification_status='CONSENTED'
      """,app,email);
    var result=new ArrayList<Map<String,Object>>();
    for(var child:children) {
      @SuppressWarnings("unchecked") List<Map<String,Object>> history=consent.post().uri("/api/v1/consent/registration-notices/guardian-history")
        .header("X-Guardian-Service-Secret",secret)
        .body(Map.of("clientId",app,"guardianEmail",email,"dataPrincipalId",child.get("minor_principal")))
        .retrieve().body(List.class);
      if(history!=null) for(var notice:history) result.add(Map.of("childName",child.get("minor_name"),"notice",notice));
    }
    return Map.of("consents",result);
  }
  @GetMapping public Object list(@PathVariable String app,@AuthenticationPrincipal Jwt jwt) {
    String email=actor(app,jwt);
    return db.queryForList("""
      select pg.id,iu.username as minor_name from parent_guardian pg join identity_users iu on iu.id=pg.minor_id
      where iu.application_public_id=? and lower(pg.email)=lower(?) and pg.verification_status='PENDING' and iu.status='INACTIVE' order by pg.created_at
      """,app,email);
  }
  @PostMapping("/{id}/code") public Object sendCode(@PathVariable String app,@PathVariable long id,@AuthenticationPrincipal Jwt jwt) {
    var g=guardian(app,jwt,id); String k=key(app,jwt,id); var existing=challenges.get(k);
    if(existing!=null && existing.expires().isAfter(Instant.now())) throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS,"A code is already active. Wait for it to expire.");
    String code=String.format("%06d",random.nextInt(1000000));
    var message=new SimpleMailMessage();message.setFrom(from);message.setTo(g.get("email").toString());message.setSubject("Guardian consent verification code");
    message.setText("Your guardian consent verification code is "+code+". It expires in 5 minutes.");mail.send(message);
    challenges.put(k,new Challenge(code,Instant.now().plusSeconds(300),0));
    return Map.of("message","Verification code sent to the guardian email address.");
  }
  @PostMapping("/{id}/notice") public synchronized Object notice(@PathVariable String app,@PathVariable long id,@AuthenticationPrincipal Jwt jwt,@RequestBody CodeRequest input) {
    var g=guardian(app,jwt,id);String k=key(app,jwt,id);var challenge=challenges.get(k);
    if(challenge==null || challenge.expires().isBefore(Instant.now()) || challenge.failures()>=5) throw denied();
    if(input.code()==null || !java.security.MessageDigest.isEqual(challenge.code().getBytes(java.nio.charset.StandardCharsets.UTF_8),input.code().getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
      challenges.put(k,new Challenge(challenge.code(),challenge.expires(),challenge.failures()+1));throw denied();
    }
    if(template.isBlank() || secret.length()<32) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Guardian consent service is not configured.");
    if(g.get("minor_dob")==null) throw new ResponseStatusException(HttpStatus.CONFLICT,"Minor date of birth is unavailable.");
    String principal=Objects.toString(g.get("minor_email"),"");if(principal.isBlank()) principal=g.get("username").toString();
    @SuppressWarnings("unchecked") Map<String,Object> data=consent.post().uri("/api/v1/consent/registration-notices").body(Map.of("clientId",app,"dataPrincipalId",principal,"templateCode",template,"dateOfBirth",g.get("minor_dob").toString())).retrieve().body(Map.class);
    String noticeId=data.get("id").toString(), token=data.get("token").toString();
    String relation="PARENT".equals(g.get("relation_with_minor"))?"parent":"lawful_guardian";
    notices.put(k,new Notice(noticeId,token));challenges.remove(k);
    var result=new LinkedHashMap<String,Object>(data);result.remove("token");
    result.put("guardian",Map.of("name",g.get("name"),"email",g.get("email"),"dateOfBirth",g.get("dob").toString(),"relationship",relation,"mobile",g.get("contact_no")));
    return result;
  }
  @PostMapping("/{id}/decline") public synchronized Object decline(@PathVariable String app,@PathVariable long id,@AuthenticationPrincipal Jwt jwt) {
    guardian(app,jwt,id); String k=key(app,jwt,id); var notice=notices.get(k);
    if(notice==null) throw denied();
    @SuppressWarnings("unchecked") Map<String,Object> decision=consent.post().uri("/api/v1/consent/registration-notices/"+notice.id()+"/decision")
      .header("X-Notice-Token",notice.token()).body(Map.of("decision","rejected","selectedRuleIds",List.of())).retrieve().body(Map.class);
    if(!"rejected".equals(decision.get("consentStatus"))) throw new ResponseStatusException(HttpStatus.CONFLICT,"Consent was not declined.");
    notices.remove(k);
    return Map.of("message","Consent declined. The minor account remains inactive.");
  }
  @PostMapping("/{id}/accept") @Transactional public synchronized Object accept(@PathVariable String app,@PathVariable long id,@AuthenticationPrincipal Jwt jwt,@RequestBody DecisionRequest input) {
    var g=guardian(app,jwt,id);String k=key(app,jwt,id);var notice=notices.get(k);
    if(notice==null || !input.declaration() || input.selectedRuleIds()==null) throw denied();
    @SuppressWarnings("unchecked") Map<String,Object> decision=consent.get().uri("/api/v1/consent/registration-notices/"+notice.id())
      .header("X-Notice-Token",notice.token()).retrieve().body(Map.class);
    if (!"accepted".equals(decision.get("consentStatus"))) {
      String relation="PARENT".equals(g.get("relation_with_minor"))?"parent":"lawful_guardian";
      @SuppressWarnings("unchecked") Map<String,Object> verification=consent.post().uri("/api/v1/consent/registration-notices/"+notice.id()+"/mailbox-verification")
        .header("X-Notice-Token",notice.token()).header("X-Guardian-Service-Secret",secret)
        .body(Map.of("name",g.get("name"),"email",g.get("email"),"dateOfBirth",g.get("dob").toString(),"relationship",relation)).retrieve().body(Map.class);
      decision=consent.post().uri("/api/v1/consent/registration-notices/"+notice.id()+"/decision")
        .header("X-Notice-Token",notice.token()).body(Map.of("decision","accepted","selectedRuleIds",input.selectedRuleIds(),"guardianReference",verification.get("reference").toString())).retrieve().body(Map.class);
    }
    if(!"accepted".equals(decision.get("consentStatus"))) throw new ResponseStatusException(HttpStatus.CONFLICT,"Consent was not accepted.");
    int updated=db.update("update identity_users set status='ACTIVE',updated_at=current_timestamp where id=? and status='INACTIVE'",g.get("minor_id"));
    if(updated!=1) throw new ResponseStatusException(HttpStatus.CONFLICT,"Account status changed.");
    db.update("update parent_guardian set verification_status='CONSENTED',updated_at=current_timestamp where id=?",id);
    String keycloakId=Objects.toString(g.get("keycloak_user_id"),""); if(keycloakId.isBlank()) throw new IllegalStateException("Minor account has no Keycloak ID.");
    keycloak.setUserEnabled(keycloakId,true);
    org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(new org.springframework.transaction.support.TransactionSynchronization(){
      @Override public void afterCompletion(int status) {if(status!=STATUS_COMMITTED) try {keycloak.setUserEnabled(keycloakId,false);} catch(RuntimeException ignored) {} else notices.remove(k);}
    });
    return Map.of("message","Consent accepted and minor account activated.");
  }
}

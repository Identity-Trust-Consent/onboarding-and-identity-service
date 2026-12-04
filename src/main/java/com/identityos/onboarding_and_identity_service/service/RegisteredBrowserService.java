package com.identityos.onboarding_and_identity_service.service;

import com.identityos.onboarding_and_identity_service.repository.OrganizationRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Browser credentials are random bearer secrets; only their hashes are stored. */
@Service
public class RegisteredBrowserService {
    private final JdbcTemplate jdbc;
    private final OrganizationRepository organizations;
    private final SecureRandom random = new SecureRandom();
    public record Context(String organization, String application, String subject, String session) {}
    public record BrowserResult(boolean recognized, String continuity, String credential) {}

    public RegisteredBrowserService(JdbcTemplate jdbc, OrganizationRepository organizations) {
        this.jdbc=jdbc; this.organizations=organizations;
    }

    public Context context(Jwt jwt, String clientId) {
        if (jwt == null || !"identity-os-app-users".equals(jwt.getClaimAsString("azp"))
                || jwt.getSubject()==null || jwt.getClaimAsString("sid")==null || jwt.getClaimAsString("sid").isBlank())
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,"A valid hosted user session is required.");
        var app=organizations.findApplicationByClientId(clientId).orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN,"Application not available."));
        Integer count=jdbc.queryForObject("select count(*) from identity_users where application_public_id=? and keycloak_user_id=? and upper(status)='ACTIVE'",
                Integer.class,app.applicationId(),jwt.getSubject());
        if (count==null || count!=1) throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Identity does not belong to this application.");
        return new Context(app.organizationId(),app.applicationId(),jwt.getSubject(),jwt.getClaimAsString("sid"));
    }

    @Transactional
    public BrowserResult check(Context context, String credential) {
        UUID existing = find(context,credential);
        if(existing==null) {
            Integer bound=jdbc.queryForObject("select count(*) from browser_session_binding where organization_id=? and application_id=? and subject_id=? and session_id=?",
                    Integer.class,context.organization(),context.application(),context.subject(),context.session());
            return new BrowserResult(false,bound!=null && bound>0 ? "FAILED" : "UNAVAILABLE",null);
        }
        jdbc.update("insert into browser_session_binding(organization_id,application_id,subject_id,session_id,browser_id,last_verified_at) values(?,?,?,?,?,now()) on conflict do nothing",
                context.organization(),context.application(),context.subject(),context.session(),existing);
        int matched=jdbc.update("update browser_session_binding set last_verified_at=now() where organization_id=? and application_id=? and subject_id=? and session_id=? and browser_id=?",
                context.organization(),context.application(),context.subject(),context.session(),existing);
        if(matched>0) jdbc.update("update registered_browser set last_used_at=now() where id=?",existing);
        return new BrowserResult(true,matched>0 ? "SUCCESS" : "FAILED",null);
    }

    @Transactional
    public BrowserResult remember(Context context, String existingCredential, String label) {
        UUID existing=find(context,existingCredential);
        if(existing!=null) return check(context,existingCredential);
        Integer bound=jdbc.queryForObject("select count(*) from browser_session_binding where organization_id=? and application_id=? and subject_id=? and session_id=?",
                Integer.class,context.organization(),context.application(),context.subject(),context.session());
        if(bound!=null && bound>0) throw new ResponseStatusException(HttpStatus.CONFLICT,"This session is already bound to another browser. Sign in again to register this browser.");
        byte[] bytes=new byte[32]; random.nextBytes(bytes);
        String credential=Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        UUID id=UUID.randomUUID();
        String display=label==null || label.isBlank()?"Browser":label.trim();
        if(display.length()>150) display=display.substring(0,150);
        jdbc.update("insert into registered_browser(id,organization_id,application_id,subject_id,credential_hash,display_name,last_used_at) values(?,?,?,?,?,?,now())",
                id,context.organization(),context.application(),context.subject(),hash(credential),display);
        jdbc.update("insert into browser_session_binding(organization_id,application_id,subject_id,session_id,browser_id,last_verified_at) values(?,?,?,?,?,now())",
                context.organization(),context.application(),context.subject(),context.session(),id);
        return new BrowserResult(true,"SUCCESS",credential);
    }

    public java.util.List<java.util.Map<String,Object>> list(Context context) {
        return jdbc.query("select id,display_name,created_at,last_used_at from registered_browser where organization_id=? and application_id=? and subject_id=? and status='ACTIVE' order by created_at desc",
                (rs,n) -> { var item=new java.util.LinkedHashMap<String,Object>(); item.put("id",rs.getString("id")); item.put("displayName",rs.getString("display_name")); item.put("createdAt",rs.getObject("created_at")); item.put("lastUsedAt",rs.getObject("last_used_at")); return item; },
                context.organization(),context.application(),context.subject());
    }

    @Transactional
    public void revoke(Context context,UUID id) {
        int changed=jdbc.update("update registered_browser set status='REVOKED',revoked_at=now() where id=? and organization_id=? and application_id=? and subject_id=? and status='ACTIVE'",
                id,context.organization(),context.application(),context.subject());
        if(changed==0) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Registered browser not found.");
    }

    private UUID find(Context c,String credential) {
        if(credential==null || !credential.matches("[A-Za-z0-9_-]{43}")) return null;
        var found=jdbc.query("select id from registered_browser where organization_id=? and application_id=? and subject_id=? and credential_hash=? and status='ACTIVE'",
                (rs,n)->rs.getObject("id",UUID.class),c.organization(),c.application(),c.subject(),hash(credential));
        return found.isEmpty()?null:found.get(0);
    }
    private byte[] hash(String value) {
        try { return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII)); }
        catch(java.security.NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
    }
}

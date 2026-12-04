package com.identityos.onboarding_and_identity_service.controller;

import com.identityos.onboarding_and_identity_service.client.trust.TrustSignalClient;
import com.identityos.onboarding_and_identity_service.service.RegisteredBrowserService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/onboarding/identity/browser")
public class RegisteredBrowserController {
    private final RegisteredBrowserService browsers;
    private final TrustSignalClient trust;
    public RegisteredBrowserController(RegisteredBrowserService browsers,TrustSignalClient trust) { this.browsers=browsers; this.trust=trust; }

    @PostMapping("/check")
    public ResponseEntity<Map<String,Object>> check(@AuthenticationPrincipal Jwt jwt,@RequestBody Map<String,String> body,HttpServletRequest request) {
        var context=browsers.context(jwt,body.get("clientId"));
        var result=browsers.check(context,cookie(request,cookieName(context.application())));
        trust.recordBrowser(jwt.getTokenValue(),context.organization(),context.application(),context.subject(),result.recognized(),result.continuity());
        return ResponseEntity.ok(Map.of("recognized",result.recognized(),"continuity",result.continuity()));
    }

    @PostMapping("/remember")
    public ResponseEntity<Map<String,Object>> remember(@AuthenticationPrincipal Jwt jwt,@RequestBody Map<String,String> body,HttpServletRequest request) {
        var context=browsers.context(jwt,body.get("clientId"));
        String name=cookieName(context.application());
        var result=browsers.remember(context,cookie(request,name),body.get("displayName"));
        trust.recordBrowser(jwt.getTokenValue(),context.organization(),context.application(),context.subject(),result.recognized(),result.continuity());
        var response=ResponseEntity.ok();
        if(result.credential()!=null) response.header(HttpHeaders.SET_COOKIE,ResponseCookie.from(name,result.credential()).httpOnly(true)
                .secure(request.isSecure()).sameSite("Lax").path("/").maxAge(Duration.ofDays(180)).build().toString());
        return response.body(Map.of("recognized",result.recognized(),"continuity",result.continuity()));
    }

    @PostMapping("/list")
    public java.util.List<Map<String,Object>> list(@AuthenticationPrincipal Jwt jwt,@RequestBody Map<String,String> body) {
        return browsers.list(browsers.context(jwt,body.get("clientId")));
    }

    @PostMapping("/revoke")
    public ResponseEntity<Void> revoke(@AuthenticationPrincipal Jwt jwt,@RequestBody Map<String,String> body,HttpServletRequest request) {
        java.util.UUID id;
        try { id=java.util.UUID.fromString(body.get("browserId")); }
        catch(RuntimeException invalid) { throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST,"Invalid browser ID."); }
        var context=browsers.context(jwt,body.get("clientId"));
        browsers.revoke(context,id);
        var result=browsers.check(context,cookie(request,cookieName(context.application())));
        trust.recordBrowser(jwt.getTokenValue(),context.organization(),context.application(),context.subject(),result.recognized(),result.continuity());
        return ResponseEntity.noContent().build();
    }

    private String cookieName(String application) { return "identity_browser_"+application.replaceAll("[^A-Za-z0-9_-]", "_"); }
    private String cookie(HttpServletRequest request,String name) {
        if(request.getCookies()!=null) for(Cookie cookie:request.getCookies()) if(name.equals(cookie.getName())) return cookie.getValue();
        return null;
    }
}

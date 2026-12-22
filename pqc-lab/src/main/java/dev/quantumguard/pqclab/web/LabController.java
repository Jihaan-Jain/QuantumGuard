package dev.quantumguard.pqclab.web;

import dev.quantumguard.pqclab.jose.KeyRing;
import dev.quantumguard.pqclab.verify.TokenVerifier;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class LabController {
    private final KeyRing keys;
    private final TokenService tokens;

    public LabController(KeyRing keys, TokenService tokens) {
        this.keys = keys;
        this.tokens = tokens;
    }

    public record IssueRequest(@NotBlank @Size(max = 128) String subject, @NotNull TokenService.Mode mode,
                               @Size(max = 64) Map<String, Object> claims) {
    }

    public record VerifyRequest(@NotBlank String token) {
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return Map.of("keys", keys.jwks());
    }

    @PostMapping("/api/tokens")
    public TokenService.Issued issue(@Valid @RequestBody IssueRequest req) {
        return tokens.issue(req.subject(), req.mode(), req.claims());
    }

    @PostMapping("/api/tokens/verify")
    public TokenVerifier.Result verify(@Valid @RequestBody VerifyRequest req) {
        return tokens.verifier().verify(req.token());
    }

    /** A protected resource: what a relying service does with a bearer token. */
    @GetMapping("/api/whoami")
    public ResponseEntity<Map<String, Object>> whoami(@RequestHeader(value = "Authorization", required = false) String auth) {
        if (auth == null || !auth.startsWith("Bearer ")) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "bearer token required"));
        }
        var r = tokens.verifier().verify(auth.substring(7));
        if (!r.valid()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", r.reason()));
        }
        return ResponseEntity.ok(Map.of("sub", r.claims().get("sub"),
                "signatures", r.signatures().stream().map(TokenVerifier.SignatureCheck::alg).toList()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<Map<String, String>> bad(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}

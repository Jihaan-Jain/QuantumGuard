package com.acme.payments.auth;

import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;

public class TokenService {
    public String issue(String subject, PrivateKey key) {
        return Jwts.builder().subject(subject).signWith(key, Jwts.SIG.RS256).compact();
    }
}

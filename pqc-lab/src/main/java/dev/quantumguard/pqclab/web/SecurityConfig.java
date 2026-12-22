package dev.quantumguard.pqclab.web;

import dev.quantumguard.pqclab.LabProperties;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/** Issuing is authenticated (an open signing endpoint is a token mint for anyone). Verifying and JWKS are public. */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http
                .csrf(c -> c.disable())   // stateless JSON API, no cookies
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(Customizer.withDefaults())
                .authorizeHttpRequests(a -> a
                        .requestMatchers(HttpMethod.GET, "/.well-known/jwks.json", "/api/whoami").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/tokens/verify").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/tokens", "/api/keys/rotate").hasRole("ISSUER")
                        .anyRequest().denyAll())
                .build();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService users(LabProperties props, PasswordEncoder encoder) {
        String pw = props.issuerAccount().password();
        return new InMemoryUserDetailsManager(User.withUsername(props.issuerAccount().username())
                .password(pw.startsWith("{") ? pw : encoder.encode(pw)).roles("ISSUER").build());
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }
}

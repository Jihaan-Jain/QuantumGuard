package dev.quantumguard.api.config;

import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.HttpMethod.POST;
import static org.springframework.http.HttpMethod.PUT;
import static org.springframework.security.config.Customizer.withDefaults;

import java.util.HashSet;
import java.util.Set;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Stateless HTTP Basic + RBAC. Roles: VIEWER < ANALYST < ADMIN (hierarchy); CI is separate and may only upload
 * scan reports. Phase 7 swaps the user source for OIDC without touching the authorization rules.
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.csrf(c -> c.disable()) // no cookies/sessions: CSRF does not apply
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(withDefaults())
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/actuator/health/**", "/actuator/info").permitAll()
                        .requestMatchers("/actuator/**").hasRole("ADMIN")
                        .requestMatchers(POST, "/api/v1/repositories/*/scans/upload").hasAnyRole("CI", "ANALYST")
                        .requestMatchers(POST, "/api/v1/repositories/*/scans").hasRole("ANALYST")
                        .requestMatchers(PUT, "/api/v1/findings/*/triage").hasRole("ANALYST")
                        .requestMatchers(POST, "/api/v1/repositories").hasRole("ADMIN")
                        .requestMatchers(PUT, "/api/v1/repositories/*").hasRole("ADMIN")
                        .requestMatchers(GET, "/api/v1/audit/**").hasRole("ADMIN")
                        .requestMatchers(POST, "/api/v1/repositories/*/investigations").hasRole("ANALYST")
                        .requestMatchers(POST, "/api/v1/investigations/*/decision").hasRole("ADMIN")
                        .requestMatchers(GET, "/api/v1/investigations/*/audit", "/api/v1/investigations/*/patch")
                        .hasRole("ADMIN")
                        .requestMatchers(GET, "/api/v1/**").hasRole("VIEWER")
                        .anyRequest().denyAll());
        return http.build();
    }

    @Bean
    static RoleHierarchy roleHierarchy() {
        return RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_ANALYST\nROLE_ANALYST > ROLE_VIEWER");
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    UserDetailsService users(QuantumGuardProperties props) {
        var bcrypt = new BCryptPasswordEncoder();
        var manager = new InMemoryUserDetailsManager();
        Set<String> seen = new HashSet<>();
        for (var u : props.security().users()) {
            if (!seen.add(u.username())) {
                throw new IllegalStateException("duplicate user: " + u.username());
            }
            String pw = u.password().startsWith("{") ? u.password() : "{bcrypt}" + bcrypt.encode(u.password());
            manager.createUser(User.withUsername(u.username()).password(pw)
                    .roles(u.roles().stream().map(Enum::name).toArray(String[]::new)).build());
        }
        return manager;
    }
}

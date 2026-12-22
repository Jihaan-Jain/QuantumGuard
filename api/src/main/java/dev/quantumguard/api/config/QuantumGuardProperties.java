package dev.quantumguard.api.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/** All QuantumGuard settings. Missing scan roots or users fail startup: there are no implicit defaults. */
@Validated
@ConfigurationProperties("quantumguard")
public record QuantumGuardProperties(@Valid @NotNull Scan scan, @Valid @NotNull Security security) {

    public record Scan(
            @NotEmpty List<String> engineCommand,
            List<String> mlCommand,   // optional: `qg-ml` for ML suggestions; empty/absent disables them
            @NotEmpty List<String> allowedRoots,
            @NotNull Duration timeout,
            @Min(1) int maxConcurrent,
            @Min(0) int queueCapacity,
            @Min(1024) long maxUploadBytes) {
    }

    public record Security(@NotEmpty List<@Valid User> users) {
    }

    /** password: either a Spring-encoded value ({bcrypt}...) or a plain value supplied via a secret/env var. */
    public record User(@NotBlank String username, @NotBlank String password, @NotEmpty List<Role> roles) {
    }

    public enum Role { VIEWER, ANALYST, ADMIN, CI }
}

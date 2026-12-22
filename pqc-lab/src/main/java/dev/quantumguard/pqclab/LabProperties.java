package dev.quantumguard.pqclab;

import dev.quantumguard.pqclab.jose.JwsAlgorithm;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.time.Instant;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/** Lab settings. The issuer credentials have no default: startup fails if they are not supplied. */
@Validated
@ConfigurationProperties("lab")
public record LabProperties(@NotBlank String issuer,
                            @DefaultValue("15m") Duration tokenTtl,
                            @DefaultValue("RS256") JwsAlgorithm classicalAlgorithm,
                            @DefaultValue("ML_DSA_65") JwsAlgorithm postQuantumAlgorithm,
                            Instant classicalCutoff,
                            boolean requirePostQuantum,
                            @Valid @NotNull Credentials issuerAccount,
                            Keys keys) {
    public record Credentials(@NotBlank String username, @NotBlank String password) {
    }

    /** Optional persistent key store; the password must be at least 12 characters when a directory is set. */
    public record Keys(String storeDir, String storePassword) {
    }
}

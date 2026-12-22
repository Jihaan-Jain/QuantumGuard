package dev.quantumguard.api.risk;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Risk policy. deadlineYear defaults to 2035: NIST IR 8547 (initial public draft, Nov 2024) proposes
 * disallowing quantum-vulnerable public-key algorithms after 2035. It is a policy deadline, not a
 * prediction of when a quantum computer arrives; organisations can set a stricter one.
 */
@Validated
@ConfigurationProperties("quantumguard.risk")
public record RiskProperties(@DefaultValue("2035") @Min(2024) @Max(2100) int deadlineYear,
                             @DefaultValue("3") @Min(0) @Max(30) int defaultMigrationYears) {
}

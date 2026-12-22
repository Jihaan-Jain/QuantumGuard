package dev.quantumguard.api.agent;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Optional: without a URL the investigation endpoints answer 503 and the rest of the API is unaffected. */
@ConfigurationProperties("quantumguard.agent")
public record AgentProperties(String url, String token, @DefaultValue("30s") Duration timeout) {
    public boolean configured() {
        return url != null && !url.isBlank() && token != null && token.length() >= 24;
    }
}

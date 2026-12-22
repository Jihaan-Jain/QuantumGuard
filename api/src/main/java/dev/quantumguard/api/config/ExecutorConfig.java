package dev.quantumguard.api.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

@Configuration
public class ExecutorConfig {

    /** Bounded pool + bounded queue: overload is rejected (HTTP 503), never queued without limit. */
    @Bean(name = "scanExecutor")
    ThreadPoolTaskExecutor scanExecutor(QuantumGuardProperties props) {
        var ex = new ThreadPoolTaskExecutor();
        ex.setCorePoolSize(props.scan().maxConcurrent());
        ex.setMaxPoolSize(props.scan().maxConcurrent());
        ex.setQueueCapacity(props.scan().queueCapacity());
        ex.setThreadNamePrefix("scan-");
        ex.setWaitForTasksToCompleteOnShutdown(false);
        ex.initialize();
        return ex;
    }
}

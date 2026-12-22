package dev.quantumguard.api.scan;

import java.nio.file.Path;
import java.util.Map;

/** Runs the discovery engine against a local directory. */
public interface EngineClient {
    EngineResult scan(Path repository);

    record EngineResult(Map<String, Object> report, Map<String, Object> cbom) {
    }

    class EngineException extends RuntimeException {
        public EngineException(String message) {
            super(message);
        }
    }
}

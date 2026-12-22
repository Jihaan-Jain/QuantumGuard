package dev.quantumguard.api.scan;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.api.config.QuantumGuardProperties;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Invokes the `qg` CLI as a subprocess: argument vector (no shell), scrubbed environment (no DB credentials
 * leak to the child), hard timeout that kills the whole process tree, private temp dir removed afterwards.
 * If an ML command is configured, `qg-ml suggest` then annotates unresolved findings. That step is optional:
 * if it fails, the scan still succeeds without suggestions.
 */
@Component
public class ProcessEngineClient implements EngineClient {
    private static final Logger log = LoggerFactory.getLogger(ProcessEngineClient.class);
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {
    };

    private final QuantumGuardProperties.Scan cfg;
    private final ObjectMapper json;

    public ProcessEngineClient(QuantumGuardProperties props, ObjectMapper json) {
        this.cfg = props.scan();
        this.json = json;
    }

    @Override
    public EngineResult scan(Path repository) {
        Path work = null;
        try {
            work = Files.createTempDirectory("qg-scan-");
            Path report = work.resolve("report.json");
            Path cbom = work.resolve("cbom.json");
            List<String> cmd = new ArrayList<>(cfg.engineCommand());
            cmd.addAll(List.of("scan", repository.toString(), "--format", "json", "-o", report.toString(),
                    "--cbom-out", cbom.toString()));
            run("engine", cmd, work);
            Path finalReport = report;
            if (cfg.mlCommand() != null && !cfg.mlCommand().isEmpty()) {
                Path annotated = work.resolve("report.ml.json");
                List<String> ml = new ArrayList<>(cfg.mlCommand());
                ml.addAll(List.of("suggest", report.toString(), "--repo", repository.toString(),
                        "-o", annotated.toString()));
                try {
                    run("ml", ml, work);
                    json.readValue(annotated.toFile(), MAP); // must be valid JSON to be used
                    finalReport = annotated;
                } catch (EngineException | IOException e) {
                    log.warn("ML suggestion step failed; continuing without suggestions: {}", e.getMessage());
                }
            }
            return new EngineResult(json.readValue(finalReport.toFile(), MAP), json.readValue(cbom.toFile(), MAP));
        } catch (IOException e) {
            throw new EngineException("engine output could not be read: " + e.getMessage());
        } finally {
            deleteQuietly(work);
        }
    }

    private void run(String what, List<String> cmd, Path work) {
        Path stderr = work.resolve(what + ".stderr.log");
        ProcessBuilder pb = new ProcessBuilder(cmd)
                .directory(work.toFile())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(stderr.toFile());
        Map<String, String> env = pb.environment();
        String path = env.getOrDefault("PATH", "/usr/local/bin:/usr/bin:/bin");
        env.clear();
        env.put("PATH", path);
        env.put("LANG", "C.UTF-8");
        try {
            long t0 = System.nanoTime();
            Process p = pb.start();
            if (!p.waitFor(cfg.timeout().toMillis(), TimeUnit.MILLISECONDS)) {
                p.descendants().forEach(ProcessHandle::destroyForcibly);
                p.destroyForcibly();
                throw new EngineException(what + " timed out after " + cfg.timeout());
            }
            int code = p.exitValue();
            log.info("{} finished exit={} durationMs={}", what, code, (System.nanoTime() - t0) / 1_000_000);
            if (code != 0) {
                throw new EngineException(what + " exited with code " + code + ": " + tail(stderr));
            }
        } catch (IOException e) {
            throw new EngineException(what + " could not be run: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new EngineException(what + " run interrupted");
        }
    }

    private static String tail(Path f) {
        try {
            String s = Files.readString(f, StandardCharsets.UTF_8).strip();
            return s.length() > 1500 ? "..." + s.substring(s.length() - 1500) : s;
        } catch (IOException e) {
            return "(no stderr)";
        }
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null) {
            return;
        }
        try (Stream<Path> s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(x -> x.toFile().delete());
        } catch (IOException e) {
            log.warn("could not delete temp dir {}", dir);
        }
    }
}

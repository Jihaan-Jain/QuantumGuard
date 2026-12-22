package dev.quantumguard.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.quantumguard.api.config.QuantumGuardProperties;
import dev.quantumguard.api.scan.EngineClient.EngineException;
import dev.quantumguard.api.scan.ProcessEngineClient;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Engine subprocess behaviour, using small shell stand-ins. The engine's arguments arrive as $1..$8. */
class ProcessEngineClientTest {

    private ProcessEngineClient client(Duration timeout, String... command) {
        return client(timeout, List.of(), command);
    }

    private ProcessEngineClient client(Duration timeout, List<String> ml, String... command) {
        var scan = new QuantumGuardProperties.Scan(List.of(command), ml, List.of("/tmp"), timeout, 1, 1, 1024 * 1024);
        var props = new QuantumGuardProperties(scan, new QuantumGuardProperties.Security(List.of()));
        return new ProcessEngineClient(props, new ObjectMapper());
    }

    @Test
    void nonZeroExitIsAnEngineErrorWithStderr() {
        var c = client(Duration.ofSeconds(10), "sh", "-c", "echo boom >&2; exit 7", "qg");
        assertThatThrownBy(() -> c.scan(Path.of("/tmp")))
                .isInstanceOf(EngineException.class).hasMessageContaining("code 7").hasMessageContaining("boom");
    }

    @Test
    void hungEngineIsKilledAtTimeout() {
        var c = client(Duration.ofMillis(300), "sh", "-c", "sleep 30", "qg");
        long t0 = System.nanoTime();
        assertThatThrownBy(() -> c.scan(Path.of("/tmp"))).isInstanceOf(EngineException.class)
                .hasMessageContaining("timed out");
        assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(5));
    }

    @Test
    void malformedOutputIsAnEngineError() {
        var c = client(Duration.ofSeconds(10), "sh", "-c", "echo not-json > \"$6\"; echo '{}' > \"$8\"", "qg");
        assertThatThrownBy(() -> c.scan(Path.of("/tmp"))).isInstanceOf(EngineException.class);
    }

    @Test
    void childEnvironmentIsScrubbed() {
        // the child writes its environment variable names into the report it returns
        var c = client(Duration.ofSeconds(10), "sh", "-c",
                "printf '{\"findings\":[],\"env\":\"%s\"}' \"$(env | cut -d= -f1 | tr '\\n' ' ')\" > \"$6\"; "
                        + "echo '{}' > \"$8\"", "qg");
        String env = (String) c.scan(Path.of("/tmp")).report().get("env");
        assertThat(env).contains("PATH").doesNotContain("HOME").doesNotContain("USER ").doesNotContain("JAVA_HOME");
    }

    private static final String FAKE_ENGINE = "printf '{\"findings\":[]}' > \"$6\"; echo '{}' > \"$8\"";

    @Test
    void mlStepAnnotatesReportWhenConfigured() {
        // fake qg-ml: args are suggest <report> --repo <path> -o <out>; writes an annotated report to $6
        var ml = List.of("sh", "-c", "printf '{\"findings\":[],\"ml\":{\"suggestions\":0}}' > \"$6\"", "qg-ml");
        var c = client(Duration.ofSeconds(10), ml, "sh", "-c", FAKE_ENGINE, "qg");
        assertThat(c.scan(Path.of("/tmp")).report()).containsKey("ml");
    }

    @Test
    void mlFailureDoesNotFailTheScan() {
        var ml = List.of("sh", "-c", "echo model missing >&2; exit 2", "qg-ml");
        var c = client(Duration.ofSeconds(10), ml, "sh", "-c", FAKE_ENGINE, "qg");
        var report = c.scan(Path.of("/tmp")).report();
        assertThat(report).doesNotContainKey("ml");
        assertThat(report).containsKey("findings");
    }
}

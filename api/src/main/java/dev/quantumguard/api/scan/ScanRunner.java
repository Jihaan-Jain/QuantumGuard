package dev.quantumguard.api.scan;

import dev.quantumguard.api.common.ApiException;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/** Executes one queued scan on the scan executor. Every outcome ends in COMPLETED or FAILED, never stuck. */
@Component
public class ScanRunner {
    private static final Logger log = LoggerFactory.getLogger(ScanRunner.class);

    private final ScanRepository scans;
    private final EngineClient engine;
    private final ScanIngestionService ingestion;
    private final MeterRegistry metrics;

    public ScanRunner(ScanRepository scans, EngineClient engine, ScanIngestionService ingestion, MeterRegistry metrics) {
        this.scans = scans;
        this.engine = engine;
        this.ingestion = ingestion;
        this.metrics = metrics;
    }

    public void run(UUID scanId, Path path) {
        MDC.put("scanId", scanId.toString());
        Timer.Sample sample = Timer.start(metrics);
        String outcome = "failed";
        try {
            update(scanId, Scan::markRunning);
            var result = engine.scan(path);
            ingestion.ingest(scanId, result.report(), result.cbom());
            outcome = "completed";
            log.info("scan completed");
        } catch (EngineClient.EngineException | ApiException e) {
            log.warn("scan failed: {}", e.getMessage());
            update(scanId, s -> s.markFailed(e.getMessage()));
        } catch (RuntimeException e) {
            log.error("scan failed unexpectedly", e);
            update(scanId, s -> s.markFailed("internal error: " + e.getClass().getSimpleName()));
        } finally {
            sample.stop(metrics.timer("quantumguard.scan.duration", "outcome", outcome));
            metrics.counter("quantumguard.scans", "outcome", outcome).increment();
            MDC.remove("scanId");
        }
    }

    private void update(UUID id, java.util.function.Consumer<Scan> change) {
        scans.findById(id).ifPresent(s -> {
            change.accept(s);
            scans.save(s);
        });
    }

    /** Scans that were queued/running when the process died can never finish: fail them explicitly. */
    @EventListener(ApplicationReadyEvent.class)
    public void failInterruptedScans() {
        var stale = scans.findByStatusIn(EnumSet.of(Scan.Status.QUEUED, Scan.Status.RUNNING));
        stale.forEach(s -> s.markFailed("interrupted by service restart"));
        scans.saveAll(stale);
        if (!stale.isEmpty()) {
            log.warn("marked {} interrupted scan(s) as FAILED", stale.size());
        }
    }
}

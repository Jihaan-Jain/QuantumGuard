package dev.quantumguard.api.scan;

import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.config.QuantumGuardProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.net.URI;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class ScanController {
    private static final MediaType CYCLONEDX = MediaType.parseMediaType("application/vnd.cyclonedx+json");

    private final ScanService service;
    private final ScanRepository scans;
    private final long maxUploadBytes;

    public ScanController(ScanService service, ScanRepository scans, QuantumGuardProperties props) {
        this.service = service;
        this.scans = scans;
        this.maxUploadBytes = props.scan().maxUploadBytes();
    }

    public record ScanResponse(UUID id, UUID repositoryId, Scan.Status status, Scan.Source source, String requestedBy,
                               Instant createdAt, Instant startedAt, Instant finishedAt, String engineVersion,
                               Integer filesScanned, Map<String, Object> summary, List<Object> engineErrors,
                               String failureReason) {
        static ScanResponse of(Scan s) {
            return new ScanResponse(s.getId(), s.getRepository().getId(), s.getStatus(), s.getSource(),
                    s.getRequestedBy(), s.getCreatedAt(), s.getStartedAt(), s.getFinishedAt(), s.getEngineVersion(),
                    s.getFilesScanned(), s.getSummary(), s.getEngineErrors(), s.getFailureReason());
        }
    }

    public record UploadRequest(@NotNull Map<String, Object> report, Map<String, Object> cbom) {
    }

    @PostMapping("/repositories/{id}/scans")
    public ResponseEntity<ScanResponse> start(@PathVariable UUID id, Principal user) {
        Scan s = service.start(id, user.getName());
        return ResponseEntity.accepted().location(URI.create("/api/v1/scans/" + s.getId())).body(ScanResponse.of(s));
    }

    @PostMapping("/repositories/{id}/scans/upload")
    public ResponseEntity<ScanResponse> upload(@PathVariable UUID id, @Valid @RequestBody UploadRequest body,
                                               HttpServletRequest request, Principal user) {
        long len = request.getContentLengthLong();
        if (len < 0 || len > maxUploadBytes) {
            throw new ApiException(HttpStatus.PAYLOAD_TOO_LARGE,
                    "upload requires Content-Length <= " + maxUploadBytes + " bytes");
        }
        Scan s = service.upload(id, body.report(), body.cbom(), user.getName());
        return ResponseEntity.created(URI.create("/api/v1/scans/" + s.getId())).body(ScanResponse.of(s));
    }

    @GetMapping("/repositories/{id}/scans")
    public List<ScanResponse> list(@PathVariable UUID id) {
        return scans.findByRepositoryIdOrderByCreatedAtDesc(id).stream().map(ScanResponse::of).toList();
    }

    @GetMapping("/scans/{id}")
    public ScanResponse get(@PathVariable UUID id) {
        return ScanResponse.of(service.get(id));
    }

    @GetMapping("/scans/{id}/cbom")
    public ResponseEntity<Map<String, Object>> cbom(@PathVariable UUID id) {
        Scan s = service.get(id);
        if (s.getCbom() == null) {
            throw ApiException.notFound("CBOM for scan", id);
        }
        return ResponseEntity.ok().contentType(CYCLONEDX).body(s.getCbom());
    }

    @GetMapping("/scans/{id}/diff")
    public ScanService.Diff diff(@PathVariable UUID id) {
        return service.diff(id);
    }
}

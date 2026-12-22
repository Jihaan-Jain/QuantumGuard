package dev.quantumguard.api.finding;

import dev.quantumguard.api.common.PageResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.UUID;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class FindingController {
    private final FindingService service;

    public FindingController(FindingService service) {
        this.service = service;
    }

    public record TriageRequest(@NotNull FindingTriage.State state, @Size(max = 2000) String comment, Long version) {
    }

    @GetMapping("/scans/{scanId}/findings")
    public PageResponse<FindingService.FindingView> list(
            @PathVariable UUID scanId,
            @RequestParam(required = false) String quantumStatus,
            @RequestParam(required = false) String usageKind,
            @RequestParam(required = false) String context,
            @RequestParam(required = false) Boolean needsReview,
            @RequestParam(required = false) String algorithm,
            @RequestParam(required = false) String path,
            @RequestParam(required = false) FindingTriage.State triage,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "100") int size) {
        var filter = new FindingService.Filter(quantumStatus, usageKind, context, needsReview, algorithm, path, triage);
        return service.list(scanId, filter, page, size);
    }

    @GetMapping("/findings/{id}")
    public FindingService.FindingView get(@PathVariable UUID id) {
        return service.get(id);
    }

    @PutMapping("/findings/{id}/triage")
    public FindingService.FindingView triage(@PathVariable UUID id, @Valid @RequestBody TriageRequest req,
                                             Principal user) {
        return service.setTriage(id, req.state(), req.comment(), req.version(), user.getName());
    }
}

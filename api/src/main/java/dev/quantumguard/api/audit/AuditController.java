package dev.quantumguard.api.audit;

import dev.quantumguard.api.common.PageResponse;
import java.time.Instant;
import java.util.Map;
import org.springframework.data.domain.PageRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/audit")
public class AuditController {
    private final AuditEventRepository events;

    public AuditController(AuditEventRepository events) {
        this.events = events;
    }

    public record AuditResponse(long id, Instant occurredAt, String actor, String action, String targetType,
                                String targetId, Map<String, Object> details) {
    }

    @GetMapping
    PageResponse<AuditResponse> list(@RequestParam(defaultValue = "0") int page,
                                     @RequestParam(defaultValue = "50") int size) {
        var p = events.findAllByOrderByIdDesc(PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200)));
        return PageResponse.of(p, e -> new AuditResponse(e.getId(), e.getOccurredAt(), e.getActor(), e.getAction(),
                e.getTargetType(), e.getTargetId(), e.getDetails()));
    }
}

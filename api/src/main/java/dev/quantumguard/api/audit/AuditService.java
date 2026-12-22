package dev.quantumguard.api.audit;

import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Append-only record of who did what. Joins the caller's transaction so the action and its audit commit together. */
@Service
public class AuditService {
    private final AuditEventRepository events;

    public AuditService(AuditEventRepository events) {
        this.events = events;
    }

    @Transactional(propagation = Propagation.REQUIRED)
    public void record(String actor, String action, String targetType, Object targetId, Map<String, Object> details) {
        events.save(new AuditEvent(actor, action, targetType, String.valueOf(targetId), details));
    }
}

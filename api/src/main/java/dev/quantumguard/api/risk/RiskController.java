package dev.quantumguard.api.risk;

import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class RiskController {
    private final RiskService risk;

    public RiskController(RiskService risk) {
        this.risk = risk;
    }

    /** Every repository ranked by its highest finding score, with the top finding explained. */
    @GetMapping("/risk")
    public List<RiskService.RepoSummary> portfolio() {
        return risk.portfolio();
    }

    @GetMapping("/repositories/{id}/risk")
    public RiskService.RepositoryRisk repository(@PathVariable UUID id,
                                                 @RequestParam(defaultValue = "50") int limit) {
        return risk.repository(id, limit);
    }
}

package dev.quantumguard.api.finding;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

public interface FindingRepository extends JpaRepository<Finding, UUID>, JpaSpecificationExecutor<Finding> {
    List<Finding> findByScanIdAndUsageKindNotIn(UUID scanId, List<String> excludedKinds);

    long countByScanId(UUID scanId);
}

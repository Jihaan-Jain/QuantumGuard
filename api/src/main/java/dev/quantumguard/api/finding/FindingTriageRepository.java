package dev.quantumguard.api.finding;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FindingTriageRepository extends JpaRepository<FindingTriage, UUID> {
    Optional<FindingTriage> findByRepositoryIdAndFindingKey(UUID repositoryId, String findingKey);

    List<FindingTriage> findByRepositoryIdAndFindingKeyIn(UUID repositoryId, Collection<String> keys);
}

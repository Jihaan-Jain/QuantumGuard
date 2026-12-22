package dev.quantumguard.api.scan;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanRepository extends JpaRepository<Scan, UUID> {
    List<Scan> findByRepositoryIdOrderByCreatedAtDesc(UUID repositoryId);

    Optional<Scan> findFirstByRepositoryIdAndStatusAndCreatedAtBeforeOrderByCreatedAtDesc(
            UUID repositoryId, Scan.Status status, Instant before);

    List<Scan> findByStatusIn(Collection<Scan.Status> statuses);

    Optional<Scan> findFirstByRepositoryIdAndStatusOrderByCreatedAtDesc(UUID repositoryId, Scan.Status status);
}

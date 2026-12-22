package dev.quantumguard.api.agent;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AgentInvestigationRepository extends JpaRepository<AgentInvestigation, String> {
    List<AgentInvestigation> findByRepositoryIdOrderByCreatedAtDesc(UUID repositoryId);
}

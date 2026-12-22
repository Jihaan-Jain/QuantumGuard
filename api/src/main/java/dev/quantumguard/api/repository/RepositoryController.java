package dev.quantumguard.api.repository;

import dev.quantumguard.api.audit.AuditService;
import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.repository.CodeRepository.Criticality;
import dev.quantumguard.api.repository.CodeRepository.Sensitivity;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.net.URI;
import java.security.Principal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/repositories")
public class RepositoryController {
    private final CodeRepositoryRepository repos;
    private final PathPolicy pathPolicy;
    private final AuditService audit;

    public RepositoryController(CodeRepositoryRepository repos, PathPolicy pathPolicy, AuditService audit) {
        this.repos = repos;
        this.pathPolicy = pathPolicy;
        this.audit = audit;
    }

    public record RepositoryRequest(
            @NotBlank @Size(max = 120) @Pattern(regexp = "[A-Za-z0-9][A-Za-z0-9._-]*") String name,
            @NotBlank @Size(max = 1024) String localPath,
            @Size(max = 120) String ownerTeam,
            @NotNull Criticality businessCriticality,
            @NotNull Sensitivity dataSensitivity,
            boolean internetFacing,
            @Min(0) @Max(100) int dataRetentionYears,
            @Min(0) @Max(30) Integer migrationYears) {
    }

    public record RepositoryResponse(UUID id, String name, String localPath, String ownerTeam,
                                     Criticality businessCriticality, Sensitivity dataSensitivity,
                                     boolean internetFacing, int dataRetentionYears, Integer migrationYears,
                                     Instant createdAt) {
        static RepositoryResponse of(CodeRepository r) {
            return new RepositoryResponse(r.getId(), r.getName(), r.getLocalPath(), r.getOwnerTeam(),
                    r.getBusinessCriticality(), r.getDataSensitivity(), r.isInternetFacing(),
                    r.getDataRetentionYears(), r.getMigrationYears(), r.getCreatedAt());
        }
    }

    @PostMapping
    @Transactional
    public ResponseEntity<RepositoryResponse> create(@Valid @RequestBody RepositoryRequest req, Principal user) {
        if (repos.existsByName(req.name())) {
            throw ApiException.conflict("repository name already exists: " + req.name());
        }
        String path = pathPolicy.resolve(req.localPath()).toString();
        var r = new CodeRepository(req.name());
        r.update(path, req.ownerTeam(), req.businessCriticality(), req.dataSensitivity(), req.internetFacing(),
                req.dataRetentionYears(), req.migrationYears());
        repos.save(r);
        audit.record(user.getName(), "REPOSITORY_CREATED", "repository", r.getId(), Map.of("name", r.getName()));
        return ResponseEntity.created(URI.create("/api/v1/repositories/" + r.getId())).body(RepositoryResponse.of(r));
    }

    @PutMapping("/{id}")
    @Transactional
    public RepositoryResponse update(@PathVariable UUID id, @Valid @RequestBody RepositoryRequest req, Principal user) {
        var r = repos.findById(id).orElseThrow(() -> ApiException.notFound("repository", id));
        if (!r.getName().equals(req.name())) {
            throw ApiException.badRequest("repository name cannot be changed");
        }
        String path = pathPolicy.resolve(req.localPath()).toString();
        r.update(path, req.ownerTeam(), req.businessCriticality(), req.dataSensitivity(), req.internetFacing(),
                req.dataRetentionYears(), req.migrationYears());
        audit.record(user.getName(), "REPOSITORY_UPDATED", "repository", id, Map.of());
        return RepositoryResponse.of(r);
    }

    @GetMapping
    public List<RepositoryResponse> list() {
        return repos.findAll(Sort.by("name")).stream().map(RepositoryResponse::of).toList();
    }

    @GetMapping("/{id}")
    public RepositoryResponse get(@PathVariable UUID id) {
        return RepositoryResponse.of(repos.findById(id).orElseThrow(() -> ApiException.notFound("repository", id)));
    }
}

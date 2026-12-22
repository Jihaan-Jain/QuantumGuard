package dev.quantumguard.api.graph;

import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.repository.CodeRepositoryRepository;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class GraphController {
    private final DependencyGraphService graphs;
    private final CodeRepositoryRepository repos;

    public GraphController(DependencyGraphService graphs, CodeRepositoryRepository repos) {
        this.graphs = graphs;
        this.repos = repos;
    }

    @GetMapping("/graph")
    public DependencyGraphService.Graph graph() {
        return graphs.build();
    }

    public record RepoRef(UUID id, String name) {
    }

    public record Dependents(UUID repository, List<RepoRef> direct, List<RepoRef> transitive) {
    }

    @GetMapping("/repositories/{id}/dependents")
    public Dependents dependents(@PathVariable UUID id) {
        repos.findById(id).orElseThrow(() -> ApiException.notFound("repository", id));
        var g = graphs.build();
        Map<UUID, String> names = new java.util.HashMap<>();
        g.nodes().forEach(n -> names.put(n.id(), n.name()));
        var direct = g.consumersOf().getOrDefault(id, java.util.Set.of()).stream()
                .map(c -> new RepoRef(c, names.get(c))).sorted(java.util.Comparator.comparing(RepoRef::name)).toList();
        var all = g.transitiveConsumers(id).stream()
                .map(c -> new RepoRef(c, names.get(c))).sorted(java.util.Comparator.comparing(RepoRef::name)).toList();
        return new Dependents(id, direct, all);
    }
}

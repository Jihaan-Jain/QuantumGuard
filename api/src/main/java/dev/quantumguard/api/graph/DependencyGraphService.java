package dev.quantumguard.api.graph;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Repository dependency graph, derived from scan inventories. Repo A depends on repo B when A's latest
 * completed scan declares a package that B's latest completed scan publishes. Built on demand: it is a
 * single indexed join, and it always reflects the newest evidence.
 */
@Service
public class DependencyGraphService {

    private static final String LATEST = """
            select distinct on (repository_id) id, repository_id from scan
            where status = 'COMPLETED' order by repository_id, finished_at desc nulls last, created_at desc""";

    public record Node(UUID id, String name, List<String> components) {
    }

    /** consumer depends on provider, through these package URLs. */
    public record Edge(UUID consumer, UUID provider, List<String> via) {
    }

    public record Graph(List<Node> nodes, List<Edge> edges) {
        public Map<UUID, Set<UUID>> consumersOf() {
            Map<UUID, Set<UUID>> m = new HashMap<>();
            edges.forEach(e -> m.computeIfAbsent(e.provider(), k -> new LinkedHashSet<>()).add(e.consumer()));
            return m;
        }

        /** Every repository that depends on {@code repo}, directly or through others. Cycle-safe. */
        public Set<UUID> transitiveConsumers(UUID repo) {
            Map<UUID, Set<UUID>> consumers = consumersOf();
            Set<UUID> seen = new LinkedHashSet<>();
            var queue = new ArrayDeque<UUID>(List.of(repo));
            while (!queue.isEmpty()) {
                for (UUID c : consumers.getOrDefault(queue.poll(), Set.of())) {
                    if (!c.equals(repo) && seen.add(c)) {
                        queue.add(c);
                    }
                }
            }
            return seen;
        }
    }

    private final JdbcTemplate jdbc;

    public DependencyGraphService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(readOnly = true)
    public Graph build() {
        Map<UUID, String> names = new HashMap<>();
        Map<UUID, List<String>> components = new HashMap<>();
        jdbc.query("with latest as (" + LATEST + ") select r.id, r.name, p.purl from latest l "
                        + "join code_repository r on r.id = l.repository_id "
                        + "left join scan_package p on p.scan_id = l.id and p.role = 'COMPONENT' order by p.purl",
                rs -> {
                    UUID id = rs.getObject(1, UUID.class);
                    names.put(id, rs.getString(2));
                    List<String> c = components.computeIfAbsent(id, k -> new ArrayList<>());
                    if (rs.getString(3) != null) {
                        c.add(rs.getString(3));
                    }
                });
        Map<List<UUID>, Set<String>> via = new HashMap<>();
        jdbc.query("with latest as (" + LATEST + ") "
                        + "select c.repository_id, p.repository_id, d.purl from latest c "
                        + "join scan_package d on d.scan_id = c.id and d.role = 'DEPENDENCY' "
                        + "join scan_package pc on pc.purl = d.purl and pc.role = 'COMPONENT' "
                        + "join latest p on p.id = pc.scan_id "
                        + "where c.repository_id <> p.repository_id",
                rs -> {
                    var key = List.of(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class));
                    via.computeIfAbsent(key, k -> new TreeSet<>()).add(rs.getString(3));
                });
        List<Node> nodes = names.entrySet().stream()
                .map(e -> new Node(e.getKey(), e.getValue(), components.get(e.getKey())))
                .sorted(Comparator.comparing(Node::name)).toList();
        List<Edge> edges = via.entrySet().stream()
                .map(e -> new Edge(e.getKey().get(0), e.getKey().get(1), List.copyOf(e.getValue())))
                .sorted(Comparator.comparing((Edge e) -> names.get(e.consumer()))
                        .thenComparing(e -> names.get(e.provider())))
                .toList();
        return new Graph(nodes, edges);
    }
}

package dev.quantumguard.api.repository;

import dev.quantumguard.api.common.ApiException;
import dev.quantumguard.api.config.QuantumGuardProperties;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Only directories under configured roots may be scanned. Paths are canonicalised with toRealPath(), so `..`
 * segments and symlinks cannot escape a root. Checked at registration AND again right before each scan.
 */
@Component
public class PathPolicy {
    private final List<Path> roots = new ArrayList<>();

    public PathPolicy(QuantumGuardProperties props) {
        for (String r : props.scan().allowedRoots()) {
            try {
                roots.add(Path.of(r).toRealPath());
            } catch (IOException e) {
                throw new IllegalStateException("allowed scan root does not exist: " + r, e);
            }
        }
    }

    public Path resolve(String raw) {
        Path p;
        try {
            p = Path.of(raw);
        } catch (RuntimeException e) {
            throw ApiException.badRequest("localPath is not a valid path");
        }
        if (!p.isAbsolute()) {
            throw ApiException.badRequest("localPath must be absolute");
        }
        Path real;
        try {
            real = p.toRealPath();
        } catch (IOException e) {
            throw ApiException.badRequest("localPath does not exist or is not readable");
        }
        if (!Files.isDirectory(real)) {
            throw ApiException.badRequest("localPath is not a directory");
        }
        for (Path root : roots) {
            if (real.startsWith(root)) {
                return real;
            }
        }
        throw ApiException.badRequest("localPath is outside the allowed scan roots");
    }
}

# syntax=docker/dockerfile:1
# Sandbox for running a repository's tests. Built from trusted inputs only; at run time it gets no network.
# JDK 25.0.5.1: ML-DSA/ML-KEM (JDK 24+) and the X25519MLKEM768 TLS group (absent in 25.0.4.1, verified).
FROM maven:3.9-eclipse-temurin-25@sha256:93b8a14ea2f412782e4e842651273b4d903e35cc496284f178fbbe2d67d00976 AS maven

FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677
COPY --from=maven /usr/share/maven /usr/share/maven
RUN ln -s /usr/share/maven/bin/mvn /usr/local/bin/mvn
# Trusted warm-up project: fetches exactly the pinned test toolchain into /opt/m2 at IMAGE BUILD time.
# Repositories are later built offline against it (as a read-only "tail" repository, Maven 3.9+).
COPY warmup /warmup
RUN mvn -B -q -Dmaven.repo.local=/opt/m2 -f /warmup/pom.xml test \
 && mvn -B -q -Dmaven.repo.local=/opt/m2 -f /warmup/pom.xml -Dmaven.compiler.release=17 test \
 && rm -rf /warmup && chmod -R a+rX /opt/m2
ENV HOME=/tmp MAVEN_ARGS="-B -o -Dmaven.repo.local=/tmp/m2 -Dmaven.repo.local.tail=/opt/m2"
WORKDIR /work

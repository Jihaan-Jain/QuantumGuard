# syntax=docker/dockerfile:1
# API + discovery engine in one image: the API runs the engine as a subprocess.
FROM eclipse-temurin:17-jdk AS jar-build
WORKDIR /src/api
COPY api/gradlew api/settings.gradle.kts api/build.gradle.kts ./
COPY api/gradle gradle
RUN --mount=type=cache,target=/root/.gradle ./gradlew --no-daemon -q dependencies > /dev/null
COPY api/src src
RUN --mount=type=cache,target=/root/.gradle ./gradlew --no-daemon -q bootJar

# The jar on its own. CI replaces this stage with a jar it already built (where Gradle's cache works):
#   docker buildx build --build-context jar=api/build/libs .
# and BuildKit then skips jar-build entirely, with no Maven Central traffic inside the image build.
FROM scratch AS jar
COPY --from=jar-build /src/api/build/libs/ /

FROM eclipse-temurin:17-jre
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
COPY discovery /tmp/discovery
RUN python3 -m venv /opt/qg && /opt/qg/bin/pip install --no-cache-dir /tmp/discovery && rm -rf /tmp/discovery
RUN useradd --system --uid 10001 --no-create-home qg
COPY --from=jar /quantumguard-api-*.jar /app/app.jar
USER 10001
ENV QG_ENGINE_COMMAND=/opt/qg/bin/qg
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]

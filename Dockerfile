# API + discovery engine in one image: the API runs the engine as a subprocess.
FROM eclipse-temurin:17-jdk AS build
WORKDIR /src/api
COPY api/gradlew api/settings.gradle.kts api/build.gradle.kts ./
COPY api/gradle gradle
RUN ./gradlew --no-daemon -q dependencies > /dev/null
COPY api/src src
RUN ./gradlew --no-daemon -q bootJar

FROM eclipse-temurin:17-jre
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
COPY discovery /tmp/discovery
RUN python3 -m venv /opt/qg && /opt/qg/bin/pip install --no-cache-dir /tmp/discovery && rm -rf /tmp/discovery
RUN useradd --system --uid 10001 --no-create-home qg
COPY --from=build /src/api/build/libs/quantumguard-api-*.jar /app/app.jar
USER 10001
ENV QG_ENGINE_COMMAND=/opt/qg/bin/qg
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]

plugins {
    java
    id("org.springframework.boot") version "3.5.16"
    id("io.spring.dependency-management") version "1.1.7"
    id("me.champeau.jmh") version "0.7.3"
}

group = "dev.quantumguard"
version = "0.1.0"

java {
    // JDK 25 (LTS): ML-DSA (FIPS 204) is in the standard SUN provider from JDK 24 (JEP 497)
    toolchain { languageVersion = JavaLanguageVersion.of(25) }
}

repositories { mavenCentral() }

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.springframework.boot:spring-boot-starter-validation")
    implementation("org.springframework.boot:spring-boot-starter-security")
    // ASN.1 only: unwrap SubjectPublicKeyInfo to the raw ML-DSA key for JWK "AKP" (draft-ietf-cose-dilithium)
    implementation("org.bouncycastle:bcprov-jdk18on:1.82")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.springframework.security:spring-security-test")
    // independent implementations for interoperability tests
    testImplementation("com.nimbusds:nimbus-jose-jwt:10.5")
    testImplementation("com.google.crypto.tink:tink:1.18.0")   // Nimbus uses Tink for Ed25519
    testImplementation("org.bouncycastle:bcpkix-jdk18on:1.82")  // test certificates for the TLS handshake tests
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<Test> {
    useJUnitPlatform()
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}

tasks.named<Jar>("jar") { enabled = false }

jmh {
    fork = 1
    warmupIterations = 3
    warmup = "1s"
    iterations = 5
    timeOnIteration = "1s"
    resultFormat = "JSON"
    jvmArgs = listOf("-Xms1g", "-Xmx1g")
    // ./gradlew jmh -PjmhInclude=KemBenchmark runs one class; default runs all
    providers.gradleProperty("jmhInclude").orNull?.let { includes = listOf(it) }
}

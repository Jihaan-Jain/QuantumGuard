plugins {
    // lets Gradle download the JDK 25 toolchain (ML-DSA needs JDK 24+, JEP 497) without a system install
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
rootProject.name = "quantumguard-pqc-lab"

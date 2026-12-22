def _deps(report):
    return [(f.library, f.version) for f in report.findings if f.usage_kind.value == "DEPENDENCY_DECLARED"]


def test_gradle(repo):
    r = repo({"build.gradle.kts": """
dependencies {
    implementation("org.bouncycastle:bcpkix-jdk18on:1.79")
    // implementation("com.auth0:java-jwt:4.4.0")
    implementation("org.springframework.boot:spring-boot-starter-web")
}"""})
    assert _deps(r) == [("org.bouncycastle:bcpkix-jdk18on", "1.79")]


def test_pyproject(repo):
    r = repo({"pyproject.toml": """
[project]
name = "x"
dependencies = ["cryptography>=42", "httpx"]
[project.optional-dependencies]
jwt = ["PyJWT[crypto]==2.9.0"]
"""})
    assert sorted(_deps(r)) == [("cryptography", "42"), ("pyjwt", "2.9.0")]


def test_usage_correlation(repo):
    r = repo({"requirements.txt": "pycryptodomex==3.20\nrsa==4.9\n",
              "app.py": "from Cryptodome.Cipher import AES\n"})
    notes = {f.library: f.notes for f in r.findings if f.usage_kind.value == "DEPENDENCY_DECLARED"}
    assert notes["pycryptodomex"] == ["imported in 1 file(s)"]
    assert "declared but no import" in notes["rsa"][0]

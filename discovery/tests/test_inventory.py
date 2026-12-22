"""Project inventory: what a repo publishes and depends on (feeds the platform's dependency graph)."""
from quantumguard_discovery.engine import scan


def write(root, files: dict[str, str]):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>com.acme</groupId><artifactId>parent</artifactId></parent>
  <artifactId>gateway</artifactId>
  <properties><lib.group>org.bouncycastle</lib.group></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>com.managed</groupId><artifactId>only-pinned</artifactId></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>${lib.group}</groupId><artifactId>bcprov-jdk18on</artifactId></dependency>
    <dependency><groupId>${project.groupId}</groupId><artifactId>gateway-core</artifactId></dependency>
    <dependency><groupId>${undefined.prop}</groupId><artifactId>ghost</artifactId></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency>
  </dependencies>
</project>"""
CORE_POM = """<project><groupId>com.acme</groupId><artifactId>gateway-core</artifactId></project>"""


def test_maven_components_and_dependencies(tmp_path):
    inv = scan(write(tmp_path, {"pom.xml": POM, "core/pom.xml": CORE_POM})).project
    assert inv["components"] == ["pkg:maven/com.acme/gateway", "pkg:maven/com.acme/gateway-core"]
    # property resolved; own module removed; unresolvable, managed-only and test-scoped deps skipped
    assert inv["dependencies"] == ["pkg:maven/org.bouncycastle/bcprov-jdk18on"]


def test_python_name_normalised_and_dev_deps_skipped(tmp_path):
    inv = scan(write(tmp_path, {
        "pyproject.toml": '[project]\nname = "KYC_Service.Core"\ndependencies = ["PyJWT>=2", "cryptography"]\n'
                          '[project.optional-dependencies]\ntest = ["pytest"]\naws = ["boto3"]\n',
        "requirements-dev.txt": "black\n",
        "requirements.txt": "requests==2.32.0  # http\n-r other.txt\n",
    })).project
    assert inv["components"] == ["pkg:pypi/kyc-service-core"]
    assert inv["dependencies"] == ["pkg:pypi/boto3", "pkg:pypi/cryptography", "pkg:pypi/pyjwt", "pkg:pypi/requests"]


def test_gradle_dependencies_without_test_configurations(tmp_path):
    inv = scan(write(tmp_path, {"build.gradle": "dependencies {\n implementation 'com.nimbusds:nimbus-jose-jwt:9.40'\n"
                                                " testImplementation 'org.junit:junit-bom:5.10.0'\n}\n"})).project
    assert inv == {"components": [], "dependencies": ["pkg:maven/com.nimbusds/nimbus-jose-jwt"]}


def test_build_files_in_test_fixtures_do_not_count(tmp_path):
    inv = scan(write(tmp_path, {"src/test/resources/fixture/pom.xml": CORE_POM})).project
    assert inv == {"components": [], "dependencies": []}

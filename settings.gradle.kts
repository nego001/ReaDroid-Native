pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS); repositories { google(); mavenCentral() } }
rootProject.name = "ReaDroidNative"
include(":app", ":f130fixture")

// R02.2AY isolated integration candidate. Release trust is still BLOCKED.
// Register before project evaluation, including root plugin classpath resolution.
val recoveryQualifiedVersions = arrayOf(
    "io.netty:netty-buffer:4.1.137.Final",
    "io.netty:netty-codec-http2:4.1.137.Final",
    "io.netty:netty-codec-http:4.1.137.Final",
    "io.netty:netty-codec-socks:4.1.137.Final",
    "io.netty:netty-codec:4.1.137.Final",
    "io.netty:netty-common:4.1.137.Final",
    "io.netty:netty-handler-proxy:4.1.137.Final",
    "io.netty:netty-handler:4.1.137.Final",
    "io.netty:netty-resolver:4.1.137.Final",
    "io.netty:netty-transport-native-unix-common:4.1.137.Final",
    "io.netty:netty-transport:4.1.137.Final",
    "org.bouncycastle:bcpkix-jdk18on:1.85",
    "org.bouncycastle:bcprov-jdk18on:1.85",
    "org.bouncycastle:bcutil-jdk18on:1.85",
    "com.google.protobuf:protobuf-java:3.25.5",
    "com.google.protobuf:protobuf-java-util:3.25.5",
    "com.google.guava:guava:33.7.2-jre",
    "commons-io:commons-io:2.14.0",
    "org.apache.commons:commons-compress:1.26.0",
    "org.bitbucket.b_c:jose4j:0.9.6",
    "org.jdom:jdom2:2.0.6.1",
    "org.apache.commons:commons-lang3:3.18.0"
)
gradle.beforeProject {
    dependencyLocking.lockAllConfigurations()
    listOf(buildscript.configurations, configurations).forEach { configs ->
        configs.configureEach {
            resolutionStrategy.force(*recoveryQualifiedVersions)
        }
    }
    val isRoot = path == ":"
    buildscript.configurations.configureEach {
        if (name == "classpath" && isCanBeResolved) {
            resolutionStrategy.activateDependencyLocking()
            if (isRoot) {
                exclude(mapOf("group" to "com.android.tools.build", "module" to "transform-api"))
                resolutionStrategy.dependencySubstitution {
                    substitute(module("com.sun.activation:javax.activation:1.2.0"))
                        .using(module("com.sun.activation:jakarta.activation:1.2.2"))
                        .because("R02.2 qualified isolated Activation replacement")
                }
            }
        }
    }
}

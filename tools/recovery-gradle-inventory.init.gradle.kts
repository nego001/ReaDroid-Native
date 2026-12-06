// Laboratory only: resolve project and buildscript graphs without modifying application manifests.
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.result.UnresolvedDependencyResult
import java.security.MessageDigest

gradle.projectsEvaluated {
    val root = gradle.rootProject
    root.tasks.register("recoveryDependencyInventory") {
        doLast {
            var graphs = 0
            var components = 0
            var artifacts = 0
            val failures = mutableListOf<String>()
            fun digest(file: java.io.File): String {
                val md = MessageDigest.getInstance("SHA-256")
                file.inputStream().use { stream ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        val n = stream.read(buffer)
                        if (n < 0) break
                        md.update(buffer, 0, n)
                    }
                }
                return md.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
            }
            fun inspect(projectPath: String, kind: String, c: org.gradle.api.artifacts.Configuration) {
                val key = "$projectPath|$kind|${c.name}"
                println("RECOVERY_GRAPH_BEGIN|$key")
                try {
                    val result = c.incoming.resolutionResult
                    val unresolved = result.allDependencies.filterIsInstance<UnresolvedDependencyResult>()
                    unresolved.forEach {
                        failures.add("$key|${it.attempted.displayName}|${it.failure.message}")
                        println("RECOVERY_UNRESOLVED|$key|${it.attempted.displayName}")
                    }
                    val modules = result.allComponents.mapNotNull { it.id as? ModuleComponentIdentifier }
                        .map { "${it.group}:${it.module}:${it.version}" }.distinct().sorted()
                    modules.forEach { println("RECOVERY_COMPONENT|$key|$it") }
                    components += modules.size
                    // Report the selected external artifacts, not project-local task outputs.
                    val view = c.incoming.artifactView {
                        componentFilter { it is ModuleComponentIdentifier }
                    }
                    val rows = view.artifacts.artifacts.map {
                        val id = it.id.componentIdentifier as ModuleComponentIdentifier
                        "${id.group}:${id.module}:${id.version}|${it.file.name}|${it.file.length()}|${digest(it.file)}"
                    }.distinct().sorted()
                    rows.forEach { println("RECOVERY_ARTIFACT|$key|$it") }
                    artifacts += rows.size
                    graphs++
                    println("RECOVERY_GRAPH_END|$key|modules=${modules.size}|artifacts=${rows.size}")
                } catch (e: Exception) {
                    failures.add("$key|${e.javaClass.simpleName}|${e.message}")
                    println("RECOVERY_GRAPH_FAILED|$key|${e.javaClass.simpleName}")
                }
            }
            root.allprojects.sortedBy { it.path }.forEach { p ->
                p.buildscript.configurations.filter { it.isCanBeResolved }.sortedBy { it.name }
                    .forEach { inspect(p.path, "buildscript", it) }
                p.configurations.filter { it.isCanBeResolved }.sortedBy { it.name }
                    .forEach { inspect(p.path, "project", it) }
            }
            println("RECOVERY_INVENTORY_SUMMARY|graphs=$graphs|componentOccurrences=$components|artifactOccurrences=$artifacts|failures=${failures.size}")
            failures.forEach { println("RECOVERY_FAILURE|$it") }
            check(failures.isEmpty()) { "Unresolved or unsupported configuration(s); no completeness claim" }
            check(graphs > 0 && artifacts > 0) { "Empty dependency inventory" }
        }
    }
}

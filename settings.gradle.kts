// CI sets MAVEN_CENTRAL_MIRROR to a Maven Central mirror, because Maven Central
// rate-limits GitHub's runners. gradle/verification-metadata.xml pins every
// artifact by SHA-256, so the mirror is trusted for availability only.
pluginManagement {
    repositories {
        google()
        System.getenv("MAVEN_CENTRAL_MIRROR")?.takeIf { it.isNotBlank() }?.let { url ->
            require(url.startsWith("https://")) { "MAVEN_CENTRAL_MIRROR must be an https URL" }
            maven(url)
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        System.getenv("MAVEN_CENTRAL_MIRROR")?.takeIf { it.isNotBlank() }?.let { url ->
            require(url.startsWith("https://")) { "MAVEN_CENTRAL_MIRROR must be an https URL" }
            maven(url)
        }
        mavenCentral()
    }
}

rootProject.name = "KeepAndroid"
include(":app")

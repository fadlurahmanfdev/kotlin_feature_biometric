import com.vanniktech.maven.publish.SonatypeHost
import java.util.Properties

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.jetbrains.kotlin.android)
    id("com.vanniktech.maven.publish") version "0.29.0"
    alias(libs.plugins.ktlint)
    alias(libs.plugins.detekt)
    alias(libs.plugins.owasp.dependency.check)
}

android {
    namespace = "com.fadlurahmanfdev.markauthenticator"
    compileSdk = 35

    defaultConfig {
        minSdk = 24

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
}

ktlint {
    version.set(libs.versions.ktlint.get())
    android.set(true)
    ignoreFailures.set(false)
    reporters {
        reporter(org.jlleitschuh.gradle.ktlint.reporter.ReporterType.PLAIN)
        reporter(org.jlleitschuh.gradle.ktlint.reporter.ReporterType.HTML)
    }
    filter {
        exclude { it.file.path.contains("/build/") }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom("$rootDir/config/detekt/detekt.yml")
    parallel = true
    source.setFrom("src/main/java", "src/main/kotlin", "src/test/java", "src/test/kotlin")
}

tasks.withType<io.gitlab.arturbosch.detekt.Detekt>().configureEach {
    jvmTarget = "1.8"
    reports {
        html.required.set(true)
        xml.required.set(true)
        sarif.required.set(true)
        txt.required.set(false)
        md.required.set(false)
    }
}

// secure.properties is optional and not in git. It only speeds up the dependency scan.
val secureProps = Properties()
rootProject.file("secure.properties").takeIf { it.exists() }?.inputStream()?.use { secureProps.load(it) }

val nvdApiKey: String? =
    secureProps.getProperty("NVD_API_KEY")?.takeIf { it.isNotBlank() }
        ?: System.getenv("NVD_API_KEY")?.takeIf { it.isNotBlank() }

dependencyCheck {
    failBuildOnCVSS = 7.0f // High and Critical fail the build
    failOnError = true // do not turn a broken scan into a pass
    formats = listOf("HTML", "SARIF")
    suppressionFile = "$rootDir/config/dependency-check/suppressions.xml"
    failBuildOnUnusedSuppressionRule = true // keep the suppression file clean
    scanConfigurations = listOf("releaseRuntimeClasspath") // what consumers of the library inherit
    nvd.apiKey = nvdApiKey
    nvd.delay = 6000
    analyzers.assemblyEnabled = false
    analyzers.kev.enabled = false
}

dependencies {
    testImplementation(libs.junit)
    testImplementation(libs.mockk)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)

    api(libs.androidx.biometric)

    // Temporary mavenLocal build: switch to the Maven Central 4.1.0 release before publishing.
    api("com.fadlurahmanfdev:crypto_vault:4.1.0")
}

mavenPublishing {
    publishToMavenCentral(SonatypeHost.CENTRAL_PORTAL)
    signAllPublications()

    coordinates("com.fadlurahmanfdev", "mark-authenticator", "0.0.1")

    pom {
        name.set("Mark Authenticator")
        description.set(
            "A comprehensive identity library for Android, designed to provide seamless integration " +
                "with features like biometric authentication, passkeys, credential management, and more, " +
                "based on Android's identity framework.",
        )
        inceptionYear.set("2026")
        url.set("https://github.com/fadlurahmanfdev/kotlin_feature_identity/")
        licenses {
            license {
                name.set("The Apache License, Version 2.0")
                url.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("http://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("fadlurahmanfdev")
                name.set("Taufik Fadlurahman Fajari")
                url.set("https://github.com/fadlurahmanfdev/")
            }
        }
        scm {
            url.set("https://github.com/fadlurahmanfdev/kotlin_feature_identity/")
            connection.set("scm:git:git://github.com/fadlurahmanfdev/kotlin_feature_identity.git")
            developerConnection.set("scm:git:ssh://git@github.com/fadlurahmanfdev/kotlin_feature_identity.git")
        }
    }
}

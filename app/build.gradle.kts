import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}


val keystoreProperties = Properties().apply {
    rootProject.file("keystore.properties").takeIf { it.isFile }?.inputStream()?.use { load(it) }
}

fun signingValue(propertyName: String, environmentName: String): String? =
    providers.environmentVariable(environmentName).orNull?.takeIf(String::isNotBlank)
        ?: keystoreProperties.getProperty(propertyName)?.takeIf(String::isNotBlank)

val releaseSigningConfigured = listOf(
    signingValue("storeFile", "MATTERBLE_KEYSTORE")?.let { rootProject.file(it) }?.takeIf { it.isFile },
    signingValue("storePassword", "MATTERBLE_KEYSTORE_PASSWORD"),
    signingValue("keyAlias", "MATTERBLE_KEY_ALIAS"),
    signingValue("keyPassword", "MATTERBLE_KEY_PASSWORD"),
).all { it != null }

android {
    namespace = "app.matterble"
    compileSdk = 36

    defaultConfig {
        applicationId = "app.matterble"
        // GrapheneOS ships Android 12+ on every supported device; the API 31 BLE
        // permission model (BLUETOOTH_SCAN / BLUETOOTH_CONNECT) keeps this app free
        // of the legacy location-coupled Bluetooth permissions.
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        resourceConfigurations += listOf("en")
    }

    if (releaseSigningConfigured) {
        signingConfigs {
            create("release") {
                storeFile = rootProject.file(signingValue("storeFile", "MATTERBLE_KEYSTORE")!!)
                storePassword = signingValue("storePassword", "MATTERBLE_KEYSTORE_PASSWORD")!!
                keyAlias = signingValue("keyAlias", "MATTERBLE_KEY_ALIAS")!!
                keyPassword = signingValue("keyPassword", "MATTERBLE_KEY_PASSWORD")!!
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Release APKs are signed with the local release key when it is configured.
            // The debug key remains the fallback so a fresh checkout can still run
            // `./gradlew installRelease` without extra signing setup.
            signingConfig = if (releaseSigningConfigured) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
        }
    }

    androidComponents {
        beforeVariants(selector().all()) {
            // The Compose-hosted tests need the debug variant's manifest, which is where `ui-test-manifest`
            // contributes its activity declaration; the release variant runs the same 32 tests against a manifest
            // that never sees it. One variant runs the suite.
            it.enableUnitTest = it.name == "debug"
        }
    }

    packaging {
        resources.excludes += setOf(
            "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
            "META-INF/DEPENDENCIES",
            "META-INF/LICENSE*",
            "META-INF/NOTICE*",
        )
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":protocol"))

    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.bouncycastle.provider)

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons.core)
    implementation(libs.compose.material.icons.extended)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.viewmodel.compose)
    implementation(libs.lifecycle.runtime.compose)
    debugImplementation(libs.compose.ui.tooling)

    implementation(libs.zxing.core)
    implementation(libs.camerax.core)
    implementation(libs.camerax.camera2)
    implementation(libs.camerax.lifecycle)
    implementation(libs.camerax.view)
    implementation(libs.androidx.browser)

    testImplementation(libs.junit.jupiter)
    testImplementation(libs.junit4)
    testImplementation(libs.coroutines.test)
    testImplementation(libs.robolectric)
    testImplementation(libs.androidx.test.core)
    testImplementation(libs.compose.ui)
    // Draws the Wi-Fi form on the JVM, so the credential-store buttons can be clicked and their answers read off
    // the screen rather than out of the state.
    testImplementation(libs.compose.ui.test.junit4)
    // The Compose rule launches `androidx.activity.ComponentActivity`, and Robolectric refuses to start an
    // activity the manifest never declared. This artifact contributes exactly that declaration, to the debug
    // variant - which is the variant the unit tests run against, since release unit tests are switched off below.
    debugImplementation(libs.compose.ui.test.manifest)
    // Robolectric is a JUnit 4 runner, so its tests are only collected if the vintage engine sits beside Jupiter;
    // `junit4` above is what compiles them.
    testRuntimeOnly(libs.junit.vintage.engine)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
    testLogging {
        events("failed", "skipped")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// The version is the workspace's: one number for every part of DNet Engine.
val workspace = rootProject.file("../../Cargo.toml").readText()
val version = Regex("""(?m)^version = "(\d+)\.(\d+)\.(\d+)""").find(workspace)!!.destructured
val (major, minor, patch) = version

// Release signing comes from a file that is never committed, best kept outside the repository and named by
// DNET_KEYSTORE_PROPERTIES; without it a release is left unsigned.
val signing = (System.getenv("DNET_KEYSTORE_PROPERTIES")?.let { file(it) } ?: rootProject.file("keystore.properties"))
    .takeIf { it.exists() }?.let { file ->
        Properties().apply { file.inputStream().use { load(it) } }
    }

android {
    namespace = "io.github.nikhlgoel.dnet"
    compileSdk = 36
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "io.github.nikhlgoel.dnet"
        minSdk = 29
        targetSdk = 36
        versionCode = major.toInt() * 10_000 + minor.toInt() * 100 + patch.toInt()
        versionName = "$major.$minor.$patch"
    }

    signingConfigs {
        if (signing != null) {
            create("release") {
                storeFile = rootProject.file(signing.getProperty("storeFile"))
                storePassword = signing.getProperty("storePassword")
                keyAlias = signing.getProperty("keyAlias")
                keyPassword = signing.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (signing != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    // One package per processor type: a phone downloads only its own.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = false
        }
    }

    packaging {
        // Compressed in the package: it makes the download about a third of the size.
        jniLibs.useLegacyPackaging = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
    }
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    // The connection core, built from its pinned source by build-android.ps1.
    implementation(files("libs/libbox.aar"))
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("androidx.webkit:webkit:1.14.0")
    // Reads the QR code of an invite. Apache-2.0; no Google services.
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}

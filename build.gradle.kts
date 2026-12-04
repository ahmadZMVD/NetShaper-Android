import org.gradle.api.GradleException

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.netshaper.mobile"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.netshaper.mobile"
        minSdk = 26
        targetSdk = 36
        versionCode = 700
        versionName = "7.0.0"

        vectorDrawables {
            useSupportLibrary = true
        }
    }

    val requireReleaseSigning = providers.gradleProperty("requireReleaseSigning")
        .map { it.equals("true", ignoreCase = true) }
        .orElse(false)
        .get()

    signingConfigs {
        val ksPath = providers.environmentVariable("RELEASE_KEYSTORE_PATH").orNull
            ?.takeIf { it.isNotBlank() }
            ?: providers.environmentVariable("NETSHAPER_KEYSTORE_FILE").orNull
        val ksPass = providers.environmentVariable("RELEASE_KEYSTORE_PASSWORD").orNull
            ?: providers.environmentVariable("NETSHAPER_STORE_PASSWORD").orNull
        val ksAlias = providers.environmentVariable("RELEASE_KEY_ALIAS").orNull
            ?: providers.environmentVariable("NETSHAPER_KEY_ALIAS").orNull
        val ksKeyPass = providers.environmentVariable("RELEASE_KEY_PASSWORD").orNull
            ?: providers.environmentVariable("NETSHAPER_KEY_PASSWORD").orNull

        if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
            create("release") {
                storeFile = file(ksPath)
                storePassword = ksPass
                keyAlias = ksAlias
                keyPassword = ksKeyPass
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = false
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            manifestPlaceholders["appName"] = "NetShaper"
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val relSign = signingConfigs.findByName("release")
            if (relSign != null) {
                signingConfig = relSign
            } else if (requireReleaseSigning) {
                throw GradleException("Release keystore required (-PrequireReleaseSigning=true) — refusing debug-key fallback.")
            } else {
                signingConfig = signingConfigs.getByName("debug")
            }
        }
        debug {
            isMinifyEnabled = false
            isDebuggable = true
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
            manifestPlaceholders["appName"] = "NetShaper Debug"
        }
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("github") {
            dimension = "distribution"
            buildConfigField("boolean", "ALLOW_DIRECT_BATTERY_EXEMPTION", "true")
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"github\"")
        }
        create("play") {
            dimension = "distribution"
            buildConfigField("boolean", "ALLOW_DIRECT_BATTERY_EXEMPTION", "false")
            buildConfigField("String", "DISTRIBUTION_CHANNEL", "\"play\"")
        }
    }

    val isBundleBuild = gradle.startParameter.taskNames.any {
        it.contains("bundle", ignoreCase = true)
    }
    splits {
        abi {
            isEnable = !isBundleBuild
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }
    bundle {
        abi { enableSplit = true }
        density { enableSplit = true }
        language { enableSplit = false }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    // Link compiled pure-Go engine when present; local mock preview compiles cleanly without it.
    val coreAar = file("libs/netshaper-core.aar")
    if (coreAar.exists()) {
        implementation(files(coreAar))
    }

    // 100% ZERO GMS / ZERO Firebase / ZERO deprecated androidx.security:security-crypto.
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")

    debugImplementation("androidx.compose.ui:ui-tooling")
}

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "space.hostnet.landesk"
    compileSdk = 35

    defaultConfig {
        applicationId = "space.hostnet.landesk"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "2.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        buildConfig = true
    }

    flavorDimensions += "dist"
    productFlavors {
        create("direct") {
            dimension = "dist"
            buildConfigField("boolean", "HAS_ACCESSIBILITY_CONTROL", "false")
        }
        create("play") {
            dimension = "dist"
            buildConfigField("boolean", "HAS_ACCESSIBILITY_CONTROL", "true")
        }
    }

    signingConfigs {
        create("release") {
            storeFile = file("../landesk-release.jks")
            storePassword = System.getenv("LANDESK_KEYSTORE_PW") ?: "LanDesk2026!Release"
            keyAlias = System.getenv("LANDESK_KEY_ALIAS") ?: "landesk"
            keyPassword = System.getenv("LANDESK_KEY_PW") ?: "LanDesk2026!Release"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}

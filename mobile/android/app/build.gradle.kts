plugins { id("com.android.application") }

// Releases are signed when CI provides the keystore. Never commit one.
val keystore: String? = System.getenv("DENOPS_KEYSTORE")

android {
    namespace = "io.github.palermostest25.denops"
    compileSdk = 36
    defaultConfig {
        applicationId = "io.github.palermostest25.denops"
        minSdk = 30
        targetSdk = 36
        versionCode = (System.getenv("DENOPS_VERSION_CODE") ?: "1").toInt()
        versionName = System.getenv("DENOPS_VERSION") ?: "dev"
    }
    signingConfigs {
        if (keystore != null) create("release") {
            storeFile = file(keystore)
            storePassword = System.getenv("DENOPS_KEYSTORE_PASSWORD")
            keyAlias = "denops"
            keyPassword = System.getenv("DENOPS_KEYSTORE_PASSWORD")
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName(if (keystore != null) "release" else "debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
    testImplementation("junit:junit:4.13.2")
}

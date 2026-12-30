plugins {
    kotlin("multiplatform") version "2.1.0"
}

group = "dev.xmss"
version = "0.1.0"

repositories {
    mavenCentral()
}

kotlin {
    jvm()
    // Native targets (add more as needed: iosArm64, iosSimulatorArm64, linuxX64, macosArm64, etc.)
    linuxX64()
    macosArm64()
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        val commonMain by getting {
            dependencies {
                // Pure Kotlin, no external deps for core
            }
        }
    }
}

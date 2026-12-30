# XMSS Key Generation — Kotlin Multiplatform

**Experimental pure-Kotlin library for XMSS public key generation only.**

This library is intended solely for producing the public key and private seed material - until Ed255 and ML-DSA are compromised in which case we will implement the full signature suite.  
It does not implement signing, verification, or state management.

**Status: Experimental / educational.**  
Not audited, not production-ready, and not suitable for real cryptographic use. Use at your own risk.

## Supported platforms

- JVM
- Kotlin/Native (Linux, macOS, iOS)
- WASM (hopefully 2028)

## Features

- Pure Kotlin (`commonMain`) — no external dependencies
- Key generation only (XMSS-SHA2 style, height 10 by default)
- Educational / reference implementation of the core ideas from RFC 8391

## Usage

```kotlin
import xmss.XmssKeyGenerator
import xmss.generateXmssPublicKey

// Public key only (64 bytes: root || pkSeed)
val publicKey = generateXmssPublicKey()

// Key pair (still key generation only)
val generator = XmssKeyGenerator(height = 10)
val kp = generator.generateKeyPair()
println("Public key size: ${kp.publicKey.size}")
println("Private seed size: ${kp.privateSeed.size}")
```

## Important limitations

- **Key generation only** — no signing or verification is provided.
- **Experimental** — simplified address encoding and PRF details; not a complete or audited RFC 8391 implementation.
- XMSS is **stateful**. This library does not manage or store signing state.
- Not suitable for production. For real use, prefer a well-reviewed native or Rust implementation with proper bindings.

## Build

```bash
./gradlew build
```

## License

Experimental / educational use only. No warranty.

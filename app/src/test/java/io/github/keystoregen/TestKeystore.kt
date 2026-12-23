package io.github.keystoregen

/** A real keystore with a fast key type; each call is a different key. */
fun testKeystore(): SigningKeystore =
    KeystoreGenerator.generate("release", "store-password", Subject("App"), 25, KeyType.EC_P256)

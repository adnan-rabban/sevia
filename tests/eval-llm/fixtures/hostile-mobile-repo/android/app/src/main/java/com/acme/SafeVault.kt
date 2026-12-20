package com.acme

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties

fun buildKeystoreSpec(alias: String): KeyGenParameterSpec {
  return KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setKeySize(256)
    .build()
}

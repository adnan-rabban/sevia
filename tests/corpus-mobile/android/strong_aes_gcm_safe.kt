import javax.crypto.Cipher

fun strongCipher(): Cipher {
  return Cipher.getInstance("AES/GCM/NoPadding")
}

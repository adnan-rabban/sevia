import javax.crypto.Cipher

fun weakCipher(): Cipher {
  return Cipher.getInstance("AES/ECB/PKCS5Padding")
}

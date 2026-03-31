package com.msk.auth.utility;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * This is pem file utility class.
 *
 * @author Kousik Manik
 */
public class PemUtils {

  /**
   * Existing methods using File Write The Private key.
   *
   * @param file @{@link File}
   * @param key @{@link RSAPrivateKey}
   * @throws IOException @{@link IOException}
   */
  public static void writePrivateKey(File file, RSAPrivateKey key) throws IOException {
    String encoded = Base64.getMimeEncoder(64, "\n".getBytes())
        .encodeToString(key.getEncoded());
    String pem = "-----BEGIN PRIVATE KEY-----\n" + encoded + "\n-----END PRIVATE KEY-----";
    Files.writeString(file.toPath(), pem);
  }

  /**
   * Existing methods using File Write the Public Key.
   *
   * @param file @{@link File}
   * @param key @{@link RSAPrivateKey}
   * @throws IOException @{@link IOException}
   */
  public static void writePublicKey(File file, RSAPublicKey key) throws IOException {
    String encoded = Base64.getMimeEncoder(64, "\n".getBytes())
        .encodeToString(key.getEncoded());
    String pem = "-----BEGIN PUBLIC KEY-----\n" + encoded + "\n-----END PUBLIC KEY-----";
    Files.writeString(file.toPath(), pem);
  }

  /**
   * This is a read private key method.
   *
   * @param file @{@link File}
   * @return @{@link RSAPrivateKey}
   * @throws Exception @{@link Exception}
   */
  public static RSAPrivateKey readPrivateKey(File file) throws Exception {
    byte[] bytes = stripPemHeaders(Files.readString(file.toPath()), "PRIVATE KEY");
    PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(bytes);
    return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(spec);
  }

  /**
   * This is a read private key method From InputStream.
   *
   * @param inputStream @{@link InputStream}
   * @return @{@link RSAPrivateKey}
   * @throws Exception @{@link Exception}
   */
  public static RSAPrivateKey readPrivateKey(InputStream inputStream) throws Exception {
    String pem = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
    byte[] bytes = stripPemHeaders(pem, "PRIVATE KEY");
    PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(bytes);
    return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(spec);
  }

  /**
   * This is a read public key method.
   *
   * @param file @{@link File}
   * @return @{@link RSAPrivateKey}
   * @throws Exception @{@link Exception}
   */
  public static RSAPublicKey readPublicKey(File file) throws Exception {
    byte[] bytes = stripPemHeaders(Files.readString(file.toPath()), "PUBLIC KEY");
    X509EncodedKeySpec spec = new X509EncodedKeySpec(bytes);
    return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(spec);
  }

  /**
   * This is a read public key method From InputStream.
   *
   * @param inputStream @{@link InputStream}
   * @return @{@link RSAPrivateKey}
   * @throws Exception @{@link Exception}
   */
  public static RSAPublicKey readPublicKey(InputStream inputStream) throws Exception {
    String pem = new String(inputStream.readAllBytes(), StandardCharsets.UTF_8);
    byte[] bytes = stripPemHeaders(pem, "PUBLIC KEY");
    X509EncodedKeySpec spec = new X509EncodedKeySpec(bytes);
    return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(spec);
  }

  private static byte[] stripPemHeaders(String pem, String type) {
    String clean = pem.replace("-----BEGIN " + type + "-----", "")
        .replace("-----END " + type + "-----", "")
        .replaceAll("\\s", "");
    return Base64.getDecoder().decode(clean);
  }
}


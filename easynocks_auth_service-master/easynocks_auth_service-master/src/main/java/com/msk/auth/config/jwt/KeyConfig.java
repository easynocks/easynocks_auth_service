package com.msk.auth.config.jwt;

import com.msk.auth.utility.PemUtils;
import jakarta.annotation.PostConstruct;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

/**
 * This is an RSA config class .
 *
 * @author Kousik Manik
 */
@Configuration
public class KeyConfig {

  @Value("${keys.folder}")
  private String keysFolder;

  @Autowired
  private JwksUtils jwksUtils;

  private RSAPublicKey publicKey;
  private RSAPrivateKey privateKey;

  /**
   * This is an init method for rsa keys.
   *
   * @throws Exception @{@link Exception}
   */
  @PostConstruct
  public void init() throws Exception {
    File folder = new File(keysFolder);
    if (!folder.exists()) {
      folder.mkdirs();
    }

    File privPem = new File(folder, "private_key.pem");
    File pubPem = new File(folder, "public_key.pem");
    File jwks = new File(folder, "jwks.json");

    if (!privPem.exists() || !pubPem.exists()) {
      KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
      kpg.initialize(2048);
      KeyPair kp = kpg.generateKeyPair();
      privateKey = (RSAPrivateKey) kp.getPrivate();
      publicKey = (RSAPublicKey) kp.getPublic();

      // write PEM
      PemUtils.writePrivateKey(privPem, privateKey);
      PemUtils.writePublicKey(pubPem, publicKey);

      // write JWKS
      String jwksJson = JwksUtils.createJwks(publicKey, "MSK");
      Files.writeString(jwks.toPath(), jwksJson, StandardCharsets.UTF_8);
    } else {
      privateKey = PemUtils.readPrivateKey(privPem);
      publicKey = PemUtils.readPublicKey(pubPem);
    }
  }

  /**
   * This is a getPrivate Key Method.
   *
   * @return @{@link RSAPrivateKey}
   */
  public RSAPrivateKey getPrivateKey() {
    return privateKey;
  }

  /**
   * This is a getPublic Key Method.
   *
   * @return @{@link RSAPrivateKey}
   */
  public RSAPublicKey getPublicKey() {
    return publicKey;
  }

}


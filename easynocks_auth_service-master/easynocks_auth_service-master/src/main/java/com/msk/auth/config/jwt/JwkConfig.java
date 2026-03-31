package com.msk.auth.config.jwt;


import com.msk.auth.utility.PemUtils;
import com.nimbusds.jose.jwk.RSAKey;
import java.io.InputStream;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * This is Jwk Configuration Class.
 *
 * @author Kousik Manik
 */
@Configuration
public class JwkConfig {

  @Value("${jwt.private-key-path}")
  private String privateKeyPath;

  @Value("${jwt.public-key-path}")
  private String publicKeyPath;

  /**
   * Generate rsaKey Bean Method.
   *
   * @return @{@link RSAKey}
   * @throws Exception @{@link Exception}
   */
  @Bean
  public RSAKey rsaKey() throws Exception {
    // load keys (adjust to your storage: classpath or absolute path)
    try (InputStream privIn = getClass().getResourceAsStream(privateKeyPath);
         InputStream pubIn = getClass().getResourceAsStream(publicKeyPath)) {

      RSAPrivateKey privateKey = PemUtils.readPrivateKey(privIn);
      RSAPublicKey publicKey = PemUtils.readPublicKey(pubIn);

      // build Nimbus RSAKey JWK (gives you both public & private info)
      return new RSAKey.Builder(publicKey)
          .privateKey(privateKey)
          .keyID("my-key-id") // any key id you want
          .build();
    }
  }
}


package com.msk.auth.config.jwt;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.security.interfaces.RSAPublicKey;
import org.springframework.stereotype.Component;

/**
 * This is a jwks config class .
 *
 * @author Kousik Manik
 */
@Component
public class JwksUtils {

  /**
   * This is a create jwks method .
   *
   * @param publicKey @{@link RSAPublicKey}
   * @param keyId @{@link String}
   * @return @{@link String}
   */
  public static String createJwks(RSAPublicKey publicKey, String keyId) {
    // Using Nimbus JOSE
    RSAKey rsaKey = new RSAKey.Builder(publicKey)
        .keyUse(KeyUse.SIGNATURE)
        .algorithm(JWSAlgorithm.RS256)
        .keyID(keyId)
        .build();
    JWKSet jwkSet = new JWKSet(rsaKey);
    return jwkSet.toJSONObject().toString();
  }
}


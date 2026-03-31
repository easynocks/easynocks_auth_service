package com.msk.auth.service;

import org.springframework.http.ResponseEntity;

/**
 * This is Interface class for taking refresh token and give new token.
 *
 * @author Kousik Manik
 */
public interface RefreshTokenService {

  public ResponseEntity<?> generateNewTokenWithRefreshToken(String refreshToken);

}

package com.msk.auth.config.jwt;

import com.easynoks.database.constant.Literal;
import com.easynoks.database.dto.jwt.JwtPayloadDto;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.msk.auth.utility.PemUtils;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import jakarta.annotation.PostConstruct;
import java.io.InputStream;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

/**
 * Utility for JWT operations with RSA keys.
 *
 * @author Kousik Manik
 */
@Component
public class JwtAuthUtils {

  private static final Logger logger = LoggerFactory.getLogger(JwtAuthUtils.class);

  private static final String AUTHORITIES_KEY = "MSK";

  @Value("${jwt.expiration-hours}")
  private Long expireHours;

  @Value("${jwt.expiration-refresh-hours}")
  private Long refreshExpireHours;

  @Value("${jwt.private-key-path}")
  private String privateKeyPath;

  @Value("${jwt.public-key-path}")
  private String publicKeyPath;

  private PrivateKey privateKey;
  private PublicKey publicKey;

  @PostConstruct
  protected void init() {
    try {
      InputStream privStream = getClass().getResourceAsStream(privateKeyPath);
      InputStream pubStream = getClass().getResourceAsStream(publicKeyPath);
      assert privStream != null;
      this.privateKey = PemUtils.readPrivateKey(privStream);
      assert pubStream != null;
      this.publicKey = PemUtils.readPublicKey(pubStream);
      logger.info("Loaded RSA keys for JWT");
    } catch (Exception e) {
      throw new IllegalStateException("Failed to load RSA keys", e);
    }
  }

  protected Date getExpirationTime() {
    return new Date(System.currentTimeMillis() + TimeUnit.HOURS.toMillis(expireHours));
  }

  protected Date getForgotPasswordExpirationTime() {
    return new Date(System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(Literal.TEN_VALUE));
  }

  protected Date getRefreshExpirationTime() {
    return new Date(System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours));
  }

  private static Map<String, Object> getStringObjectMap(JwtPayloadDto jwtPayloadDto) {
    Map<String, Object> payload = new HashMap<>();
    payload.put(Literal.userId, jwtPayloadDto.getUserId());
    payload.put(Literal.mobileNumber, jwtPayloadDto.getMobileNumber());
    payload.put(Literal.email, jwtPayloadDto.getEmailId());
    payload.put(Literal.fullName, jwtPayloadDto.getFullName());
    payload.put(Literal.userUuid, jwtPayloadDto.getUserUuid());
    payload.put(Literal.status, jwtPayloadDto.getStatus());
    payload.put(Literal.role, jwtPayloadDto.getRole());
    payload.put(Literal.tokenType, jwtPayloadDto.getTokenType());
    payload.put(Literal.language, jwtPayloadDto.getLanguage());
    payload.put(Literal.isPhoneVerified, jwtPayloadDto.isPhoneVerified());
    payload.put(Literal.createdAtMs, jwtPayloadDto.getCreatedAtMs());
    return payload;
  }

  /**
   * This is Method For GenerateToken Method.
   *
   * @param authentication @{@link Authentication}
   * @param jwtPayloadDto @{@link JwtPayloadDto}
   * @return @{@link String}
   * @throws JsonProcessingException @{@link JsonProcessingException}
   */
  public String generateToken(Authentication authentication, JwtPayloadDto jwtPayloadDto) throws JsonProcessingException {
    Map<String, Object> payload = getStringObjectMap(jwtPayloadDto);
    String authorities = authentication.getAuthorities().stream()
        .map(GrantedAuthority::getAuthority)
        .collect(Collectors.joining(Literal.COMA_STRING));
    try {
      return Jwts.builder()
          .id(jwtPayloadDto.getMobileNumber())
          .claim(AUTHORITIES_KEY, authorities)
          .subject(authentication.getName())
          .claims(payload)
          .issuedAt(new Date())
          .expiration(getExpirationTime())
          .signWith(privateKey, SignatureAlgorithm.RS256)
          .compact();
    } catch (Exception ex) {
      logger.error("Error generating token", ex);
      throw ex;
    }
  }

  /**
   * This is a generate Refresh Token Method.
   *
   * @param authentication @{@link Authentication}
   * @param jwtPayloadDto @{@link JwtPayloadDto}
   * @return @{@link String}
   * @throws JsonProcessingException @{@link JsonProcessingException}
   */
  public String generateRefreshToken(Authentication authentication, JwtPayloadDto jwtPayloadDto)
      throws JsonProcessingException {
    Map<String, Object> payload = getStringObjectMap(jwtPayloadDto);
    String authorities = authentication.getAuthorities().stream()
        .map(GrantedAuthority::getAuthority)
        .collect(Collectors.joining(Literal.COMA_STRING));
    try {
      return Jwts.builder()
          .id(jwtPayloadDto.getMobileNumber())
          .claim(AUTHORITIES_KEY, authorities)
          .subject(authentication.getName())
          .claims(payload)
          .issuedAt(new Date())
          .expiration(getRefreshExpirationTime())
          .signWith(privateKey, SignatureAlgorithm.RS256)
          .compact();
    } catch (Exception ex) {
      logger.error("Error generating refresh token", ex);
      throw ex;
    }
  }

  /**
   * This is Method For GenerateForgot Password Token Method.
   *
   * @param authentication @{@link Authentication}
   * @param jwtPayloadDto @{@link JwtPayloadDto}
   * @return @{@link String}
   * @throws JsonProcessingException @{@link JsonProcessingException}
   */
  public String generateForgotPasswordToken(Authentication authentication, JwtPayloadDto jwtPayloadDto)
      throws JsonProcessingException {
    Map<String, Object> payload = getStringObjectMap(jwtPayloadDto);
    String authorities = authentication.getAuthorities().stream()
        .map(GrantedAuthority::getAuthority)
        .collect(Collectors.joining(Literal.COMA_STRING));
    try {
      return Jwts.builder()
          .id(jwtPayloadDto.getMobileNumber())
          .claim(AUTHORITIES_KEY, authorities)
          .subject(authentication.getName())
          .claims(payload)
          .issuedAt(new Date())
          .expiration(getForgotPasswordExpirationTime())
          .signWith(privateKey, SignatureAlgorithm.RS256)
          .compact();
    } catch (Exception ex) {
      logger.error("Error generating token", ex);
      throw ex;
    }
  }

  /**
   * This is a Validated Jwt Token Method.
   *
   * @param authToken @{@link String}
   * @return @{@link Boolean}
   */
  public boolean validateToken(String authToken) {
    Jwts.parser().verifyWith(publicKey).build().parseSignedClaims(authToken);
    return true;
  }

  /**
   * This Is a Decode Jwt Token Method.
   *
   * @param authToken @{@link String}
   * @return @{@link JwtPayloadDto}
   */
  public JwtPayloadDto decodeToken(String authToken) {
    Claims claims = Jwts.parser().verifyWith(publicKey).build()
        .parseSignedClaims(authToken).getPayload();
    JwtPayloadDto dto = new JwtPayloadDto();
    dto.setUserId((String) claims.get(Literal.userId));
    dto.setMobileNumber((String) claims.get(Literal.mobileNumber));
    dto.setEmailId((String) claims.get(Literal.email));
    dto.setFullName((String) claims.get(Literal.fullName));
    dto.setUserUuid((String) claims.get(Literal.userUuid));
    dto.setStatus((String) claims.get(Literal.status));
    dto.setRole((String) claims.get(Literal.role));
    dto.setTokenType((String) claims.get(Literal.tokenType));
    dto.setLanguage((String) claims.get(Literal.language));
    dto.setPhoneVerified((Boolean) claims.get(Literal.isPhoneVerified));
    dto.setCreatedAtMs((Long) claims.get(Literal.createdAtMs));
    return dto;
  }

}

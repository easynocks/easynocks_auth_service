package com.msk.auth.serviceimpl;

import com.easynoks.database.constant.Literal;
import com.easynoks.database.dto.jwt.JwtPayloadDto;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.msk.auth.config.jwt.JwtAuthUtils;
import com.msk.auth.response.BaseResponse;
import com.msk.auth.service.RefreshTokenService;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

/**
 * This is a refresh token service implementation class .
 *
 * @author Kousik Manik
 */
@Service
public class RefreshTokenServiceImpl implements RefreshTokenService {

  @Value("${jwt.expiration-hours}")
  private Long expireHours;

  @Value("${jwt.expiration-refresh-hours}")
  private Long refreshExpireHours;

  @Autowired
  private BaseResponse baseResponse;

  @Autowired
  private JwtAuthUtils jwtAuthUtils;

  private static final Logger logger = LoggerFactory.getLogger(RefreshTokenServiceImpl.class);


  /**
   * Generates a new access token and refresh token using a valid refresh token. The refresh token
   * is validated and decoded to extract the user payload. If valid, a new access token and refresh
   * token are generated with updated expiry times. If the refresh token is null, invalid, expired,
   * or an unexpected error occurs, an appropriate error response is returned.
   *
   * @param refreshToken the refresh token used to generate new JWT tokens
   * @return {@link ResponseEntity} containing newly generated tokens on success or an appropriate response on failure
   */
  @Override
  public ResponseEntity<?> generateNewTokenWithRefreshToken(String refreshToken) {
    try {

      if (refreshToken == null || refreshToken.trim().isEmpty()) {
        logger.warn("Refresh token is missing or empty");
        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "Refresh token must not be null or empty"
        );
      }

      if (jwtAuthUtils.validateToken(refreshToken)) {
        JwtPayloadDto jwtPayloadDto = jwtAuthUtils.decodeToken(refreshToken);

        if (!Literal.RT.equals(jwtPayloadDto.getTokenType())) {
          logger.warn(
              "Token type validation failed while refreshing token. Expected=RT, Actual={}",
              jwtPayloadDto.getTokenType()
          );
          return baseResponse.errorResponse(
              HttpStatus.UNAUTHORIZED,
              "Invalid token type. Refresh token required"
          );
        }

        Map<String, Object> responseMap = new HashMap<String, Object>(Literal.THREE_VALUE, Literal.ONE_VALUE);

        long now = System.currentTimeMillis();
        long accessTokenExpireAt = now + TimeUnit.HOURS.toMillis(expireHours);
        long refreshTokenExpireAt = now + TimeUnit.HOURS.toMillis(refreshExpireHours);

        responseMap.put(Literal.token, generateJwtToken(jwtPayloadDto));
        responseMap.put(Literal.tokenExpire, accessTokenExpireAt);
        responseMap.put(Literal.refreshToken, generateRefreshJwtToken(jwtPayloadDto));
        responseMap.put(Literal.refreshTokenExpire, refreshTokenExpireAt);

        logger.info(
            "New tokens generated successfully for userId={}, accessTokenExpireAt={}, refreshTokenExpireAt={}",
            jwtPayloadDto.getUserId(),
            accessTokenExpireAt,
            refreshTokenExpireAt
        );

        return baseResponse.successResponse(responseMap);
      } else {
        logger.warn("Invalid or expired refresh token");
        return baseResponse.errorResponse(
            HttpStatus.UNAUTHORIZED,
            "Refresh token is invalid or expired"
        );
      }
    } catch (Exception e) {
      logger.error("Unexpected error while generating new token using refresh token", e);
      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "Unable to generate new token at this moment. Please try again later"
      );
    }
  }

  /**
   * this is a generate jwt token method .
   *
   * @param jwtPayloadDto @{@link JwtPayloadDto}
   * @return @{@link String}
   */
  private String generateJwtToken(JwtPayloadDto jwtPayloadDto) throws JsonProcessingException {

    jwtPayloadDto.setTokenType(Literal.AT);
    UsernamePasswordAuthenticationToken authenticationToken;
    authenticationToken = new UsernamePasswordAuthenticationToken(
        jwtPayloadDto.getMobileNumber(),
        null
    );
    SecurityContextHolder.getContext().setAuthentication(authenticationToken);
    return jwtAuthUtils.generateToken(authenticationToken, jwtPayloadDto);
  }

  /**
   * this is a generate jwt token method .
   *
   * @param jwtPayloadDto @{@link JwtPayloadDto}
   * @return @{@link String}
   */
  private String generateRefreshJwtToken(JwtPayloadDto jwtPayloadDto) throws JsonProcessingException {
    jwtPayloadDto.setTokenType(Literal.RT);
    UsernamePasswordAuthenticationToken authenticationToken;
    authenticationToken = new UsernamePasswordAuthenticationToken(
        jwtPayloadDto.getMobileNumber(),
        null
    );
    SecurityContextHolder.getContext().setAuthentication(authenticationToken);
    return jwtAuthUtils.generateRefreshToken(authenticationToken, jwtPayloadDto);
  }
}

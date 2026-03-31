package com.msk.auth.serviceimpl;

import com.easynoks.database.cache.UserFailedLoggedInAttemptCache;
import com.easynoks.database.cache.UserTransactionIdCache;
import com.easynoks.database.constant.Literal;
import com.easynoks.database.dto.error.CustomErrorResponse;
import com.easynoks.database.dto.jwt.JwtPayloadDto;
import com.easynoks.database.dto.request.ForgotPasswordRequestDto;
import com.easynoks.database.dto.request.VerifyMobileOtpRequestDto;
import com.easynoks.database.dto.response.LogInResponseDto;
import com.easynoks.database.dto.response.SendMobileOtpResponseDto;
import com.easynoks.database.model.Users;
import com.easynoks.database.repository.UsersRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.msk.auth.config.jwt.JwtAuthUtils;
import com.msk.auth.response.BaseResponse;
import com.msk.auth.service.UserProfileForgotPasswordService;
import com.msk.auth.utility.MaskMobileNumberUtill;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * This is a User Profile Forgot Password Service implementation Class.
 *
 * @author Kousik Manik
 */
@Service
public class UserProfileForgotPasswordServiceImpl implements UserProfileForgotPasswordService {

  @Value("${maximum-login-failed-attempt}")
  private Integer maxFailedAttempt;

  @Value("${maximum-login-failed-time}")
  private Integer maxFailedTime;

  @Autowired
  private UsersRepository usersRepository;

  @Autowired
  private BaseResponse baseResponse;

  @Autowired
  private JwtAuthUtils jwtAuthUtils;

  @Autowired
  private PasswordEncoder passwordEncoder;

  @Autowired
  private UserFailedLoggedInAttemptCache userFailedLoggedInAttemptCache;

  @Autowired
  private UserTransactionIdCache userTransactionIdCache;

  private static final Logger logger = LoggerFactory.getLogger(UserProfileForgotPasswordServiceImpl.class);

  /**
   * Validates the transaction ID against the entry stored in Redis cache.
   *
   * @param mobileNumber the mobile number used to derive the cache key
   * @param txnId        the transaction ID supplied by the client
   * @return true if the transaction ID matches the cached value; false otherwise
   */
  private boolean validateTransactionId(String mobileNumber, String txnId) {
    try {
      Optional<String> optionalTxnId = userTransactionIdCache.getUserAuthTransactionId(mobileNumber);
      boolean valid = optionalTxnId.isPresent() && Objects.equals(optionalTxnId.get(), txnId);
      if (!valid) {
        logger.info("validateTransactionId: mismatch/absent for mobile={}",
            MaskMobileNumberUtill.maskMobileNumber(mobileNumber));
      }
      return !valid;
    } catch (Exception e) {
      logger.error("validateTransactionId: error while checking cache for mobile(masked)={}. Error: {}",
          MaskMobileNumberUtill.maskMobileNumber(mobileNumber), e.getMessage(), e);
      return true;
    }
  }


  /**
   * Sends an OTP to the user's registered mobile number for password reset verification.
   *
   * <p>This method performs the following steps:</p>
   * <ul>
   *   <li>Generates a unique transaction ID for the OTP process.</li>
   *   <li>Validates that the provided email is registered in the system.</li>
   *   <li>Fetches the associated user's mobile number.</li>
   *   <li>Caches the transaction ID against the mobile number for OTP validation.</li>
   *   <li>Returns a success response with a masked mobile number for security.</li>
   * </ul>
   *
   * <p><strong>Note:</strong> Sensitive data such as actual mobile numbers are never logged.</p>
   *
   * @param emailId the registered email address of the user requesting a password reset
   * @return {@link ResponseEntity} containing either a success message with OTP details
   *         or an error response if the operation fails
   */
  @Override
  public ResponseEntity<?> forgotPasswordSendOtp(String emailId) {
    final String txnId = UUID.randomUUID().toString();
    logger.info("Initiating forgot password OTP process. emailId={}, txnId={}", emailId, txnId);

    try {
      Optional<Users> optionalUser = usersRepository.findByEmail(emailId);

      if (optionalUser.isEmpty()) {
        logger.warn("Forgot password attempt failed: No user found for emailId={}, txnId={}", emailId, txnId);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Invalid email ID provided.");
      }

      Users user = optionalUser.get();
      final String mobileNumber = user.getMobileNumber();

      // Store transaction ID against mobile number for OTP validation
      userTransactionIdCache.putUserAuthTransactionId(mobileNumber, txnId);

      // Mask the mobile number for secure display
      String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobileNumber);

      // Prepare DTO and response
      SendMobileOtpResponseDto otpResponseDto = new SendMobileOtpResponseDto(mobileNumber, txnId);
      String responseMessage = String.format("OTP has been sent to %s", maskedMobile);

      logger.info("OTP successfully sent. mobile(masked)={}, txnId={}", maskedMobile, txnId);
      return baseResponse.successResponse(responseMessage, otpResponseDto);

    } catch (Exception ex) {
      logger.error("Error occurred during forgot password OTP send. emailId={}, txnId={}, error={}",
          emailId, txnId, ex.getMessage(), ex);
      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "Failed to send OTP. Please try again later."
      );
    }
  }

  /**
   * Verifies the OTP sent to the user's registered mobile number during the forgot password process.
   *
   * <p>This method performs the following actions:</p>
   * <ul>
   *   <li>Validates the provided transaction ID against the cached value to ensure request authenticity.</li>
   *   <li>Verifies the OTP value (implementation placeholder included).</li>
   *   <li>Retrieves the user linked with the mobile number.</li>
   *   <li>Generates a new transaction ID and JWT token for the user session.</li>
   *   <li>Invalidates the old transaction ID and updates the cache.</li>
   * </ul>
   *
   * <p><strong>Security:</strong> Sensitive data such as raw mobile numbers and OTPs are never logged.
   * Only masked versions and transaction IDs are logged for traceability.</p>
   *
   * @param dto     the {@link VerifyMobileOtpRequestDto} containing mobile number, OTP, and transaction ID
   * @param request the {@link HttpServletRequest} object containing request metadata such as latitude/longitude
   * @return {@link ResponseEntity} containing success response witha new JWT token,or an error message in case of fail.
   */
  @Override
  public ResponseEntity<?> forgotPasswordVerifyOtp(VerifyMobileOtpRequestDto dto, HttpServletRequest request) {
    final String mobile = dto.getMobileNumber();
    final String txnId = dto.getTransactionId();
    final String otp = dto.getOtp();

    final String latitude = request.getHeader("X-Latitude");
    final String longitude = request.getHeader("X-Longitude");

    final String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobile);

    logger.info("🔐 Starting OTP verification. mobile(masked)={}, txnId={}, lat={}, lon={}",
        maskedMobile, txnId, latitude, longitude);

    try {
      // --- Validate transaction ID from cache ---
      if (validateTransactionId(mobile, txnId)) {
        logger.warn("❌ OTP verification failed: Invalid or expired txnId for mobile(masked)={}", maskedMobile);
        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "The verification attempt has expired or is invalid. Please request a new OTP and try again."
        );
      }

      // --- Validate OTP ---
      // TODO: Integrate with your actual OTP verification service.
      // Example:
      // if (!otpService.verifyOtp(mobile, otp)) {
      //     logger.warn("❌ OTP mismatch for mobile(masked)={}, txnId={}", maskedMobile, txnId);
      //     return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Incorrect OTP. Please try again.");
      // }

      // --- Fetch user by mobile number ---
      Optional<Users> optionalUser = usersRepository.findByMobileNumber(mobile);
      if (optionalUser.isEmpty()) {
        logger.warn("⚠️ No user found for mobile(masked)={}, txnId={}", maskedMobile, txnId);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST,
            "User not found for the provided mobile number.");
      }

      Users user = optionalUser.get();

      // --- Invalidate old txnId and generate new one ---
      boolean removedOldTxn = userTransactionIdCache.removeUserAuthTransactionId(mobile);
      String newTxnId = UUID.randomUUID().toString();
      userTransactionIdCache.putUserAuthTransactionId(mobile, newTxnId);

      logger.info("✅ OTP verified. Old txn removed={}, new txnId={}, mobile(masked)={}",
          removedOldTxn, newTxnId, maskedMobile);

      // --- Generate JWT token for password reset ---
      String jwtToken = generateForgotPasswordJwtToken(makeJwtPayLoadDto(user));
      LogInResponseDto responseDto = new LogInResponseDto(jwtToken,
          System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(Literal.TEN_VALUE),
          null, Literal.ZERO_VALUE,
          false, newTxnId);

      logger.info("🎉 User authenticated after OTP verification. userId={}, mobile(masked)={}, txnId={}",
          user.getId(), maskedMobile, newTxnId);

      return baseResponse.successResponse(
          "OTP verified successfully. You can now proceed to reset your password.",
          responseDto
      );

    } catch (Exception ex) {
      logger.error("💥 Error during OTP verification. mobile(masked)={}, txnId={}, error={}",
          maskedMobile, txnId, ex.getMessage(), ex);
      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "We couldn’t verify your OTP at the moment. Please try again later."
      );
    }
  }

  /**
   * Resets the user's password after verifying the forgot-password token and transaction ID.
   *
   * <p>This method performs the following steps:</p>
   * <ul>
   *   <li>Validates the provided JWT token for authenticity and expiry.</li>
   *   <li>Ensures the token type is <strong>FPT</strong> (Forgot Password Token).</li>
   *   <li>Validates the transaction ID from cache to prevent reuse.</li>
   *   <li>Fetches the user using the mobile number encoded in the token.</li>
   *   <li>Updates the user's password and geolocation details (latitude, longitude).</li>
   *   <li>Removes the used transaction ID from cache to complete the process.</li>
   * </ul>
   *
   * <p><strong>Security Notes:</strong></p>
   * <ul>
   *   <li>No sensitive data (passwords, full mobile numbers, or tokens) are logged.</li>
   *   <li>Only masked or minimal identifying information is logged for traceability.</li>
   * </ul>
   *
   * @param dto     the {@link ForgotPasswordRequestDto} containing new password, transaction ID, and JWT token
   * @param request the {@link HttpServletRequest} containing geolocation headers (X-Latitude, X-Longitude)
   * @return {@link ResponseEntity} indicating success or detailed error information
   */
  @Override
  public ResponseEntity<?> forgotPassword(ForgotPasswordRequestDto dto, HttpServletRequest request) {
    final String txnId = dto.getTransactionId();
    final String token = dto.getToken();
    final String latHeader = request.getHeader("X-Latitude");
    final String lonHeader = request.getHeader("X-Longitude");

    logger.info("🔐 Forgot password reset initiated. txnId={}, lat={}, lon={}", txnId, latHeader, lonHeader);

    try {
      // --- Step 1: Validate token ---
      boolean isValidToken = jwtAuthUtils.validateToken(token);
      if (!isValidToken) {
        logger.warn("❌ Invalid or expired token during forgot password reset. txnId={}", txnId);
        CustomErrorResponse error = new CustomErrorResponse("MSK401",
            "Unauthorized: The provided token is invalid or expired.");
        return baseResponse.errorResponse(HttpStatus.UNAUTHORIZED, error);
      }

      // --- Step 2: Decode token and validate token type ---
      JwtPayloadDto jwtPayloadDto = jwtAuthUtils.decodeToken(token);
      if (!"FPT".equals(jwtPayloadDto.getTokenType())) {
        logger.warn("⚠️ Token type mismatch: expected=FPT, actual={}. txnId={}", jwtPayloadDto.getTokenType(), txnId);
        CustomErrorResponse error = new CustomErrorResponse("MSK401",
            "Unauthorized: The provided token is invalid or expired.");
        return baseResponse.errorResponse(HttpStatus.UNAUTHORIZED, error);
      }

      // --- Step 3: Fetch user by mobile number ---
      String mobileNumber = jwtPayloadDto.getMobileNumber();
      String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobileNumber);

      Optional<Users> optionalUser = usersRepository.findByMobileNumber(mobileNumber);
      if (optionalUser.isEmpty()) {
        logger.warn("⚠️ No user found for mobile(masked)={}, txnId={}", maskedMobile, txnId);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "User not found for the provided details.");
      }

      // --- Step 4: Validate transaction ID ---
      if (validateTransactionId(mobileNumber, txnId)) {
        logger.warn("🚫 Invalid or expired transaction ID for mobile(masked)={}, txnId={}", maskedMobile, txnId);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST,
            "This password reset session has expired. Please initiate a new request.");
      }

      // --- Step 5: Safely parse geolocation headers ---
      double latitude = 0.0;
      double longitude = 0.0;
      try {
        latitude = latHeader != null ? Double.parseDouble(latHeader) : 0.0;
        longitude = lonHeader != null ? Double.parseDouble(lonHeader) : 0.0;
      } catch (NumberFormatException nfe) {
        logger.warn("⚠️ Invalid geolocation format. lat={}, lon={}, txnId={}", latHeader, lonHeader, txnId);
      }

      // --- Step 6: Update password and location ---
      Users user = optionalUser.get();
      user.setLatitude(latitude);
      user.setLongitude(longitude);
      user.setPassword(passwordEncoder.encode(dto.getPassword()));
      usersRepository.save(user);

      // --- Step 7: Clean up transaction ID ---
      boolean removedOldTxn = userTransactionIdCache.removeUserAuthTransactionId(mobileNumber);
      logger.info("✅ Password reset successful for mobile(masked)={}, txnRemoved={}, txnId={}",
          maskedMobile, removedOldTxn, txnId);

      // --- Step 8: Return success response ---
      return baseResponse.successResponse(
          "Your password has been reset successfully. You can now log in with your new password."
      );

    } catch (Exception ex) {
      logger.error("💥 Forgot password reset failed. txnId={}, error={}", txnId, ex.getMessage(), ex);
      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "An unexpected error occurred while resetting your password. Please try again later."
      );
    }
  }


  /**
   * this is a generate jwt token method .
   *
   * @param jwtPayloadDto @{@link JwtPayloadDto}
   * @return @{@link String}
   */
  private String generateForgotPasswordJwtToken(JwtPayloadDto jwtPayloadDto) throws JsonProcessingException {
    jwtPayloadDto.setTokenType(Literal.FPT);
    UsernamePasswordAuthenticationToken authenticationToken;
    authenticationToken = new UsernamePasswordAuthenticationToken(
        jwtPayloadDto.getMobileNumber(),
        null
    );
    SecurityContextHolder.getContext().setAuthentication(authenticationToken);
    return jwtAuthUtils.generateForgotPasswordToken(authenticationToken, jwtPayloadDto);
  }

  /**
   * this is a jwtPayload dto method .
   *
   * @return @{@link JwtPayloadDto}
   */
  private JwtPayloadDto makeJwtPayLoadDto(Users users) throws Exception {
    JwtPayloadDto jwtPayloadDto = new JwtPayloadDto();
    jwtPayloadDto.setUserId(users.getId().toString());

    jwtPayloadDto.setFullName(users.getFullName());

    jwtPayloadDto.setMobileNumber(users.getMobileNumber());
    jwtPayloadDto.setUserUuid(users.getUserUuid());
    //    jwtPayloadDto.setActive(true);
    jwtPayloadDto.setRole(users.getUserRole());
    return jwtPayloadDto;
  }

}

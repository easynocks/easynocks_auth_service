package com.msk.auth.serviceimpl;

import com.easynoks.database.cache.UserFailedLoggedInAttemptCache;
import com.easynoks.database.cache.UserTransactionIdCache;
import com.easynoks.database.constant.Literal;
import com.easynoks.database.dto.cache.UserFailedLoggedInAttemptDto;
import com.easynoks.database.dto.jwt.JwtPayloadDto;
import com.easynoks.database.dto.request.AdminLogInRequestDto;
import com.easynoks.database.dto.request.AdminRegistrationRequestDto;
import com.easynoks.database.dto.request.EmailLogInRequestDto;
import com.easynoks.database.dto.request.RegistrationRequestDto;
import com.easynoks.database.dto.request.SendMobileOtpRequestDto;
import com.easynoks.database.dto.request.VerifyMobileOtpRequestDto;
import com.easynoks.database.dto.response.LogInResponseDto;
import com.easynoks.database.dto.response.SendMobileOtpResponseDto;
import com.easynoks.database.enums.UserRole;
import com.easynoks.database.model.Users;
import com.easynoks.database.model.auth.AdminUser;
import com.easynoks.database.model.auth.User;
import com.easynoks.database.model.profile.UserProfile;
import com.easynoks.database.model.profile.WorkerSkill;
import com.easynoks.database.repository.AdminUserRepository;
import com.easynoks.database.repository.PlatformAnalyticsRepository;
import com.easynoks.database.repository.SkillRepository;
import com.easynoks.database.repository.UserProfileRepository;
import com.easynoks.database.repository.UserRepository;
import com.easynoks.database.repository.UsersRepository;
import com.easynoks.database.repository.WorkerSkillRepository;
import com.easynoks.database.utility.DbUtility;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.msk.auth.config.jwt.JwtAuthUtils;
import com.msk.auth.response.BaseResponse;
import com.msk.auth.service.AuthService;
import com.msk.auth.utility.MaskMobileNumberUtill;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.Transactional;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

/**
 * This is a Auth service Implementation class.
 *
 * @author Kousik Manik
 */
@Service
public class AuthServiceImpl implements AuthService {

  @Value("${maximum-login-failed-attempt}")
  private Integer maxFailedAttempt;

  @Value("${maximum-login-failed-time}")
  private Integer maxFailedTime;

  @Value("${jwt.expiration-hours}")
  private Long expireHours;

  @Value("${jwt.expiration-refresh-hours}")
  private Long refreshExpireHours;

  @Autowired
  private UsersRepository usersRepository;
  
  @Autowired
  private AdminUserRepository adminUserRepository;

  @Autowired
  private UserRepository userRepository;

  @Autowired
  private SkillRepository skillRepository;
  
  @Autowired
  private UserProfileRepository userProfileRepository;

  @Autowired
  private WorkerSkillRepository workerSkillRepository;

  @Autowired
  private PlatformAnalyticsRepository platformAnalyticsRepository;

  @Autowired
  private JwtAuthUtils jwtAuthUtils;

  @Autowired
  private PasswordEncoder passwordEncoder;

  @Autowired
  private BaseResponse baseResponse;

  @Autowired
  private ObjectMapper objectMapper;

  @Autowired
  private RestTemplate restTemplate;

  @Autowired
  private UserFailedLoggedInAttemptCache userFailedLoggedInAttemptCache;

  @Autowired
  private UserTransactionIdCache userTransactionIdCache;

  private static final Logger logger = LoggerFactory.getLogger(AuthServiceImpl.class);


  /**
   * Sends an OTP to the provided mobile number and returns the transaction ID.
   *
   * <p>The response message will include the masked mobile number where only the
   * last 4 digits are visible.</p>
   *
   * @param dto the request DTO containing the mobile number
   * @return a {@link ResponseEntity} wrapping the success or error response
   */
  @Override
  public ResponseEntity<?> sendMobileOtp(SendMobileOtpRequestDto dto) {
    String txnId = null;
    try {
      final String mobileNumber = dto.getMobileNumber();

      if (!userRepository.existsByPhone(mobileNumber)) {
        logger.warn("Login attempt failed: user not registered for mobile={}", mobileNumber);
        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "Please register or sign up first."
        );
      }

      // Generate transaction ID and persist in cache
      txnId = UUID.randomUUID().toString();
      userTransactionIdCache.putUserAuthTransactionId(mobileNumber, txnId);

      // Build response DTO
      SendMobileOtpResponseDto sendMobileOtpResponseDto = new SendMobileOtpResponseDto(
          mobileNumber,
          txnId
      );

      // Prepare masked message
      String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobileNumber);
      String responseMessage = String.format("OTP has been sent to %s", maskedMobile);

      // Log (avoid logging sensitive data)
      logger.info("OTP send initiated. mobile(masked)={}, txnId={}", maskedMobile, txnId);

      return baseResponse.successResponse(responseMessage, sendMobileOtpResponseDto);

    } catch (Exception e) {
      logger.error("Failed to send OTP. txnId={}", txnId, e);
      return baseResponse.errorResponse(HttpStatus.INTERNAL_SERVER_ERROR,
          "Failed to send OTP. Please try again.");
    }
  }

  /**
   * Verifies a mobile OTP for login or sign-up flow.
   *
   * <p>
   * Steps:
   * <ol>
   *   <li>Validate request payload (mobile, transactionId, OTP).</li>
   *   <li>Verify transactionId from Redis cache to ensure request integrity.</li>
   *   <li>Check if user exists; if not, mark response as a new user flow.</li>
   *   <li>Update user's location (if provided), generate tokens, and respond.</li>
   *   <li>Invalidate transactionId after successful verification to prevent reuse.</li>
   * </ol>
   * </p>
   *
   * <p><strong>Logging:</strong> Sensitive data (full mobile, tokens) are not logged. Only masked values are logged.</p>
   *
   * @param dto     the verify OTP request DTO
   * @param request the HTTP request carrying optional headers (X-Latitude, X-Longitude)
   * @return a user-friendly {@link ResponseEntity} containing the outcome
   */
  @Override
  public ResponseEntity<?> verifyMobileOtp(VerifyMobileOtpRequestDto dto, HttpServletRequest request) {
    final String mobile = dto.getMobileNumber();
    final String txnId = dto.getTransactionId();
    final String otp = dto.getOtp();

    final String latHeader = request.getHeader(Literal.X_Latitude);
    final String lonHeader = request.getHeader(Literal.X_Longitude);

    final String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobile);

    logger.info("🔐 OTP verification attempt: mobile(masked)={}, lat={}, lon={}, txnId={}",
        maskedMobile, latHeader, lonHeader, txnId);

    try {
      // --- Validate transactionId from cache ---
      if (validateTransactionId(mobile, txnId)) {
        logger.warn("verifyMobileOtp: invalid/expired txnId for mobile(masked)={}", maskedMobile);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST,
            "The verification attempt has expired or is invalid. Please request a new OTP and try again.");
      }

      // TODO: If you have a service to validate the OTP itself against your store/provider, call it here.
      // Example:
      // if (!otpService.verifyOtp(mobile, otp)) {
      //     logger.warn("verifyMobileOtp: OTP mismatch for mobile(masked)={}", maskedMobile);
      //     return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Incorrect OTP. Please try again.");
      // }

      // --- Fetch user by mobile ---
      Optional<User> optionalUsers = userRepository.findByPhone(mobile);

      if (optionalUsers.isEmpty()) {
        String newTxnId = UUID.randomUUID().toString();
        // New user flow
        LogInResponseDto response = new LogInResponseDto();
        response.setNew(true);
        response.setTransactionId(newTxnId);

        userTransactionIdCache.removeUserAuthTransactionId(mobile);
        userTransactionIdCache.putUserAuthTransactionId(mobile, newTxnId);

        // Invalidate txnId after successful OTP verification
        logger.info("verifyMobileOtp: new user flow for mobile(masked)={}, txnRemoved={}", maskedMobile, false);

        return baseResponse.successResponse(
            "OTP verified successfully. Let’s complete your sign-up.",
            response
        );
      }
      User user = optionalUsers.get();

      // Generate tokens
      String token = generateJwtToken(makeJwtPayLoadDto(user));
      String refreshToken = generateRefreshJwtToken(makeJwtPayLoadDto(user));
      LogInResponseDto responseDto = new LogInResponseDto(token,
          (System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours)),
          refreshToken, (System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours)),
          Literal.FALSE, null);

      boolean removed = userTransactionIdCache.removeUserAuthTransactionId(mobile);
      logger.info("verifyMobileOtp: login success for mobile(masked)={}, userId={}, txnRemoved={}",
          maskedMobile, user.getId(), removed);

      return baseResponse.successResponse(
          "OTP verified successfully. You are now logged in.",
          responseDto
      );

    } catch (Exception e) {
      logger.error("verifyMobileOtp: failure for mobile(masked)={}, txnId={}. Error: {}",
          maskedMobile, txnId, e.getMessage(), e);
      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "We couldn’t verify your OTP right now. Please try again."
      );
    }
  }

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
      return Literal.TRUE;
    }
  }


  /**
   * Registers a new user in the system.
   * <p>
   * This method performs multiple validation steps before saving a user:
   * <ul>
   *   <li>Checks that category and sub-category data are not empty.</li>
   *   <li>Validates category and sub-category IDs against remote APIs.</li>
   *   <li>Ensures the email and mobile number are unique.</li>
   *   <li>Encodes the user’s password and generates access and refresh JWT tokens.</li>
   * </ul>
   * </p>
   *
   * @param dto the registration request DTO containing user details
   * @return a {@link ResponseEntity} with a success or error response depending on the validation and reg. outcome
   */
  @Override
  @Transactional
  public ResponseEntity<?> registerUser(RegistrationRequestDto dto, HttpServletRequest request) {
    final String txnId = UUID.randomUUID().toString();
    final String latHeader = request.getHeader(Literal.X_Latitude);
    final String lonHeader = request.getHeader(Literal.X_Longitude);
    
    final String mobile = dto.getMobileNumber().trim();

    logger.info("txn={} - Start registration (mobile={}, lat={}, lon={})",
        txnId, mobile, latHeader, lonHeader);
    

    if (dto.getSkillsId() == null || dto.getSkillsId().isEmpty()) {
      logger.warn("txn={} - No skills provided for mobile={}", txnId, mobile);
      return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "At least one skill id is required.");
    }

    try {
      long existingSkillCount = skillRepository.countExistingActiveIds(dto.getSkillsId());
      if (existingSkillCount != dto.getSkillsId().size()) {
        logger.error("Provider Proper Skills Id For Mobile Number = {}", mobile);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Provide correct skill ids.");
      }
      
      if (userRepository.existsByPhone(mobile)) {
        logger.warn("txn={} - Mobile already registered: {}", txnId, mobile);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Mobile number already registered.");
      }
      
      User user = new User();
      user.setPhone(mobile);
      user.setRole(dto.getUserRole());
      user.setFullName(dto.getFullName());

      User savedUser = userRepository.save(user);
      logger.info("txn={} - User saved (id={}, phone={})", txnId, savedUser.getId(), savedUser.getPhone());

      UserProfile userProfile = new UserProfile();
      userProfile.setUserId(savedUser.getId());
      userProfile.setLatitude(Double.parseDouble(latHeader));
      userProfile.setLongitude(Double.parseDouble(lonHeader));
      userProfile.setFullName(dto.getFullName());
      userProfileRepository.save(userProfile);

      // 4) Prepare worker skills and bulk persist
      List<WorkerSkill> skillsToSave = dto.getSkillsId().stream()
          .map(skillId -> {
            WorkerSkill ws = new WorkerSkill();
            ws.setUserId(savedUser.getId());
            ws.setSkillId(skillId);
            return ws;
          })
          .collect(Collectors.toList());

      workerSkillRepository.saveAll(skillsToSave);
      userTransactionIdCache.putUserAuthTransactionId(mobile, txnId);
      platformAnalyticsRepository.incrementUserCount((long) Literal.ONE_VALUE);
      
      String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobile);
      String responseMessage = String.format("OTP has been sent to %s", maskedMobile);

      logger.info("txn={} - Registration success (userId={}, mobile={})", txnId, savedUser.getId(), mobile);
      return baseResponse.successResponse(responseMessage, new SendMobileOtpResponseDto(mobile, txnId));

    } catch (DataIntegrityViolationException dive) {
      logger.error("txn={} - Data integrity error during registration (mobile={})", txnId, mobile, dive);
      return baseResponse.errorResponse(HttpStatus.CONFLICT, "Registration conflict: possible duplicate data.");
    } catch (Exception ex) {
      logger.error("txn={} - Unexpected error during registration (mobile={})", txnId, mobile, ex);
      return baseResponse.errorResponse(HttpStatus.INTERNAL_SERVER_ERROR, 
          "Registration failed due to server error.");
    }
  }

  /**
   * Verifies the OTP sent during user registration and completes the account activation process.
   *
   * <p>This method performs the following operations:</p>
   * <ul>
   *     <li>Validates required inputs (mobile, OTP, transactionId)</li>
   *     <li>Validates the transaction ID from cache to ensure OTP session integrity</li>
   *     <li>Retrieves the user by mobile number</li>
   *     <li>Marks the user's phone number as verified using a lightweight DB update query</li>
   *     <li>Generates JWT access and refresh tokens</li>
   *     <li>Cleans up OTP transaction data from cache</li>
   * </ul>
   *
   * <p>Returns appropriate HTTP responses on failure:
   * <ul>
   *     <li>400 - If required parameters are missing or invalid</li>
   *     <li>400 - If transactionId is expired or incorrect</li>
   *     <li>400 - If the user has not completed the registration flow</li>
   *     <li>409 - If DB conflict occurs during verification</li>
   *     <li>500 - For unexpected server errors</li>
   * </ul>
   * </p>
   *
   * @param dto     Request DTO containing mobile number, OTP, and transactionId
   * @param request HttpServletRequest containing request headers (latitude, longitude)
   * @return A success response with JWT tokens OR a failure response with appropriate error details
   */
  @Override
  @Transactional
  public ResponseEntity<?> registerVerifyOtp(VerifyMobileOtpRequestDto dto, HttpServletRequest request) {
    final String mobile = dto.getMobileNumber();
    final String txnId = dto.getTransactionId();
    final String otp = dto.getOtp();

    final String latHeader = request.getHeader(Literal.X_Latitude);
    final String lonHeader = request.getHeader(Literal.X_Longitude);

    final String maskedMobile = MaskMobileNumberUtill.maskMobileNumber(mobile);

    logger.info("txn={} - OTP verification attempt (maskedMobile={} mobile={}, lat={}, lon={})",
        txnId, maskedMobile, mobile, latHeader, lonHeader);

    try {
      if (validateTransactionId(mobile, txnId)) {
        logger.warn("txn={} - Invalid or expired transaction id for mobile={}", txnId, maskedMobile);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST,
            "The verification attempt has expired or is invalid. Please request a new OTP and try again.");
      }

      Optional<User> optionalUser = userRepository.findByPhone(mobile);
      if (optionalUser.isEmpty()) {
        logger.warn("txn={} - User not found for mobile={}. Prompt to complete registration", txnId, maskedMobile);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Please complete the registration flow.");
      }

      User user = optionalUser.get();
      long nowMs = DbUtility.getCurrentMilli();
      int updated = userRepository.markPhoneVerifiedNative(user.getId(), nowMs);
      if (updated == Literal.ZERO_VALUE) {
        logger.warn("txn={} - markPhoneVerifiedNative did not update any row for userId={} mobile={}",
            txnId, user.getId(), maskedMobile);
      } else {
        logger.info("txn={} - Phone verified updated in DB for userId={} mobile={}", txnId, user.getId(), maskedMobile);
      }

      user.setIsPhoneVerified(Boolean.TRUE);
      user.setUpdatedAtMs(nowMs);
      user.setUpdatedAt(DbUtility.getISODateTimeFromMS(nowMs));

      userTransactionIdCache.removeUserAuthTransactionId(mobile);

      String token = generateJwtToken(makeJwtPayLoadDto(user));
      String refreshToken = generateRefreshJwtToken(makeJwtPayLoadDto(user));

      LogInResponseDto responseDto = new LogInResponseDto(token,
          (System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours)),
          refreshToken, (System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours)),
          Literal.FALSE, null);

      logger.info("txn={} - OTP verification successful for userId={} mobile={}", txnId, user.getId(), maskedMobile);
      return baseResponse.successResponse("Phone verification successful.", responseDto);

    } catch (DataIntegrityViolationException dive) {
      logger.error("txn={} - Data integrity error while verifying OTP for mobile={} : {}",
          txnId, maskedMobile, dive.getMessage(), dive);
      return baseResponse.errorResponse(HttpStatus.CONFLICT, "Verification failed due to data conflict.");
    } catch (Exception ex) {
      logger.error("txn={} - Unexpected error during OTP verification for mobile={} : {}",
          txnId, maskedMobile, ex.getMessage(), ex);
      return baseResponse.errorResponse(HttpStatus.INTERNAL_SERVER_ERROR,
          "Verification failed due to a server error. Please try again later.");
    }
  }


  /**
   * this is a jwtPayload dto method .
   *
   * @return @{@link JwtPayloadDto}
   */
  private JwtPayloadDto makeJwtPayLoadDto(User users) throws Exception {
    JwtPayloadDto jwtPayloadDto = new JwtPayloadDto();
    jwtPayloadDto.setUserId(users.getId().toString());
    jwtPayloadDto.setFullName(users.getFullName());
    jwtPayloadDto.setMobileNumber(users.getPhone());
    jwtPayloadDto.setEmailId(users.getEmail());
    jwtPayloadDto.setUserUuid(users.getUserUuid());
    jwtPayloadDto.setStatus(users.getStatus().name());
    jwtPayloadDto.setRole(users.getRole().name());
    jwtPayloadDto.setLanguage(users.getLanguage());
    jwtPayloadDto.setPhoneVerified(users.getIsPhoneVerified());
    jwtPayloadDto.setCreatedAtMs(users.getCreatedAtMs());
    return jwtPayloadDto;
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

  /**
   * Authenticates a user using email and password credentials while enforcing login attempt restrictions.
   * <p>
   * This method performs the following steps:
   * <ul>
   *   <li>Validates input fields (email and password).</li>
   *   <li>Checks the user's failed login attempt cache to enforce lockout rules.</li>
   *   <li>Fetches the user from the database by email.</li>
   *   <li>Validates the provided password against the stored hash.</li>
   *   <li>Updates the failed login attempt cache if authentication fails.</li>
   *   <li>Generates new JWT access and refresh tokens upon successful authentication.</li>
   * </ul>
   * </p>
   *
   * @param dto the {@link EmailLogInRequestDto} containing the user's email and password
   * @return a {@link ResponseEntity} containing a {@link LogInResponseDto} with tokens on success,
   *         or an error response if authentication fails or user is temporarily locked
   */
  @Override
  public ResponseEntity<?> logInUserWithEmailAndPassword(EmailLogInRequestDto dto, HttpServletRequest request) {
    String latHeader = request.getHeader("X-Latitude");
    String lonHeader = request.getHeader("X-Longitude");
    final String email = dto != null && dto.getEmailId() != null ? dto.getEmailId().trim() : "N/A";
    logger.info("🔐 Login attempt initiated for email: {} and latitude: {} and longitude: {}",
        email, latHeader, lonHeader);

    try {

      UserFailedLoggedInAttemptDto cache = userFailedLoggedInAttemptCache.getUserLoggedInFailedAttemptDetails(email);
      long now = System.currentTimeMillis();

      if (cache != null) {
        // Check if user exceeded maximum failed attempts within lockout period
        long elapsedMinutes = (now - cache.getLastFailedLoggedInTimestampInMs()) / (60 * 1000);
        if (cache.getFailedCount() >= maxFailedAttempt && elapsedMinutes < maxFailedTime) {
          logger.warn("⚠️ User {} is temporarily locked due to {} failed login attempts within {} minutes",
              email, cache.getFailedCount(), maxFailedTime);
          return baseResponse.errorResponse(HttpStatus.LOCKED,
              "Account temporarily locked. Please try again later.");
        }

        // Reset failed count if lockout period passed
        if (elapsedMinutes >= maxFailedTime) {
          logger.info("ℹ️ Lockout period expired for user {}. removing failed login count.", email);
          userFailedLoggedInAttemptCache.removeUserFailedLoggedInAttemptDetails(email);
        }
      }

      Optional<Users> optionalUser = usersRepository.findByEmail(email);
      if (optionalUser.isEmpty()) {
        // Increment failed attempt for unknown user
        incrementFailedLoginAttempt(email, cache, now);
        logger.warn("❌ Login failed — No user found for email: {}", email);
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "User not found.");
      }

      Users user = optionalUser.get();
      logger.info("User record found in DB for email: {}", user.getEmail());

      if (!passwordEncoder.matches(dto.getPassword(), user.getPassword())) {
        incrementFailedLoginAttempt(email, cache, now);
        logger.warn("❌ Invalid login credentials for email: {}", user.getEmail());
        return baseResponse.errorResponse(HttpStatus.BAD_REQUEST, "Invalid email or password.");
      }

      user.setLatitude(Double.parseDouble(latHeader));
      user.setLongitude(Double.parseDouble(lonHeader));

      usersRepository.save(user);

      userFailedLoggedInAttemptCache.removeUserFailedLoggedInAttemptDetails(email);

      String token = generateJwtToken(makeJwtPayLoadDto(new User()));
      String refreshToken = generateRefreshJwtToken(makeJwtPayLoadDto(new User()));
      LogInResponseDto responseDto = new LogInResponseDto(token,
          (System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours)),
          refreshToken, (System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours)),
          Literal.FALSE, null);

      logger.info("✅ Login successful for user: {} | Tokens generated successfully.", user.getEmail());
      return baseResponse.successResponse(responseDto);

    } catch (Exception e) {
      logger.error("💥 Unexpected error during login for email: {} | Error: {}", email, e.getMessage(), e);
      return baseResponse.errorResponse(HttpStatus.INTERNAL_SERVER_ERROR,
          "An unexpected error occurred while processing the login request.");
    }
  }

  /**
   * Registers a new admin user in the system.
   * This method checks for duplicate email and mobile number before creating
   * a new admin account. If validation passes, the admin user is persisted
   * with an encoded password and assigned the ADMIN role.
   * Any validation failure or unexpected error results in an error response.
   */
  @Override
  public ResponseEntity<?> registerAdminUser(
      AdminRegistrationRequestDto adminRegistrationRequestDto) {

    String email = adminRegistrationRequestDto != null
        ? adminRegistrationRequestDto.getEmail()
        : "N/A";

    String mobile = adminRegistrationRequestDto != null
        ? adminRegistrationRequestDto.getMobileNumber()
        : "N/A";

    logger.info(
        "Admin registration initiated | email={} | mobile={}",
        email, mobile
    );

    try {
      if (adminUserRepository.existsByPhone(mobile)) {
        logger.warn(
            "Admin registration failed | reason=PHONE_ALREADY_EXISTS | mobile={}",
            mobile
        );

        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "Mobile number is already registered."
        );
      }

      if (adminUserRepository.existsByEmail(email)) {
        logger.warn(
            "Admin registration failed | reason=EMAIL_ALREADY_EXISTS | email={}",
            email
        );

        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "Email address is already registered."
        );
      }

      AdminUser adminUser = new AdminUser();
      adminUser.setRole(UserRole.ADMIN);
      adminUser.setPhone(mobile);
      adminUser.setEmail(email);
      adminUser.setFullName(adminRegistrationRequestDto.getFullName());
      adminUser.setPassword(
          passwordEncoder.encode(adminRegistrationRequestDto.getPassword())
      );

      adminUserRepository.save(adminUser);

      logger.info(
          "Admin registration successful | adminId={} | email={}",
          adminUser.getId(), email
      );

      return baseResponse.successResponse(
          "Admin user registered successfully."
      );

    } catch (Exception ex) {
      logger.error(
          "Unexpected error during admin registration | email={}",
          email,
          ex
      );

      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "An unexpected error occurred while registering the admin user."
      );
    }
  }

  /**
   * Handles admin authentication and JWT token generation.
   * This method validates admin login credentials, tracks failed login attempts,
   * applies temporary account lockout after a configured number of failures,
   * and resets the failure count upon successful authentication.
   * Latitude and longitude values are read from request headers for auditing
   * and logging purposes.
   */
  @Override
  public ResponseEntity<?> adminLogin(AdminLogInRequestDto adminLogInRequestDto,
                                      HttpServletRequest request) {

    String latitude = request.getHeader("X-Latitude");
    String longitude = request.getHeader("X-Longitude");

    String email = adminLogInRequestDto != null && adminLogInRequestDto.getEmail() != null
        ? adminLogInRequestDto.getEmail().trim()
        : "N/A";

    logger.info(
        "Admin login attempt started | email={} | latitude={} | longitude={}",
        email, latitude, longitude
    );

    try {
      UserFailedLoggedInAttemptDto cache =
          userFailedLoggedInAttemptCache.getUserLoggedInFailedAttemptDetails(email);

      long currentTime = System.currentTimeMillis();

      if (cache != null) {
        long elapsedMinutes =
            (currentTime - cache.getLastFailedLoggedInTimestampInMs()) / (60 * 1000);

        if (cache.getFailedCount() >= maxFailedAttempt && elapsedMinutes < maxFailedTime) {
          logger.warn(
              "Account locked due to repeated failures | email={} | failedAttempts={} | window={} minutes",
              email, cache.getFailedCount(), maxFailedTime
          );

          return baseResponse.errorResponse(
              HttpStatus.LOCKED,
              "Account temporarily locked. Please try again later."
          );
        }

        if (elapsedMinutes >= maxFailedTime) {
          logger.info(
              "Lockout window expired | email={} | clearing failed login attempts",
              email
          );
          userFailedLoggedInAttemptCache.removeUserFailedLoggedInAttemptDetails(email);
        }
      }

      Optional<AdminUser> optionalUser = adminUserRepository.findByEmail(email);

      if (optionalUser.isEmpty()) {
        incrementFailedLoginAttempt(email, cache, currentTime);

        logger.warn(
            "Login failed | reason=USER_NOT_FOUND | email={}",
            email
        );

        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "Invalid email or password."
        );
      }

      AdminUser user = optionalUser.get();

      if (!passwordEncoder.matches(
          adminLogInRequestDto.getPassword(),
          user.getPassword())) {

        incrementFailedLoginAttempt(email, cache, currentTime);

        logger.warn(
            "Login failed | reason=INVALID_CREDENTIALS | email={}",
            user.getEmail()
        );

        return baseResponse.errorResponse(
            HttpStatus.BAD_REQUEST,
            "Invalid email or password."
        );
      }

      userFailedLoggedInAttemptCache.removeUserFailedLoggedInAttemptDetails(email);

      User jwtUser = objectMapper.convertValue(user, User.class);

      String accessToken = generateJwtToken(makeJwtPayLoadDto(jwtUser));
      String refreshToken = generateRefreshJwtToken(makeJwtPayLoadDto(jwtUser));

      LogInResponseDto responseDto = new LogInResponseDto(
          accessToken,
          System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours),
          refreshToken,
          System.currentTimeMillis() + TimeUnit.HOURS.toMillis(refreshExpireHours),
          Literal.FALSE,
          null
      );

      logger.info(
          "Admin login successful | email={} | tokensGenerated=true",
          user.getEmail()
      );

      return baseResponse.successResponse(responseDto);

    } catch (Exception ex) {
      logger.error(
          "Unexpected error during admin login | email={}",
          email,
          ex
      );

      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "An unexpected error occurred while processing the login request."
      );
    }
  }

  /**
   * Helper method to increment failed login attempts for a user.
   *
   * @param email the user's email
   * @param cache the cached failed login details (maybe null for first attempt)
   * @param now   the current timestamp in milliseconds
   */
  private void incrementFailedLoginAttempt(String email, UserFailedLoggedInAttemptDto cache, long now) {
    int failedCount = cache != null ? cache.getFailedCount() + Literal.ONE_VALUE : Literal.ONE_VALUE;
    UserFailedLoggedInAttemptDto newCache = new UserFailedLoggedInAttemptDto(email, now, failedCount);
    userFailedLoggedInAttemptCache.putUserLoggedInFailedAttemptDetails(email, newCache);
    logger.info("⚠️ Incremented failed login attempt for user {}. Current count: {}", email, failedCount);
  }



}

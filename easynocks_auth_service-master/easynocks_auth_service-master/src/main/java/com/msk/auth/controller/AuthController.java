package com.msk.auth.controller;

import com.easynoks.database.constant.Literal;
import com.easynoks.database.dto.request.AdminLogInRequestDto;
import com.easynoks.database.dto.request.AdminRegistrationRequestDto;
import com.easynoks.database.dto.request.EmailLogInRequestDto;
import com.easynoks.database.dto.request.RegistrationRequestDto;
import com.easynoks.database.dto.request.SendMobileOtpRequestDto;
import com.easynoks.database.dto.request.VerifyMobileOtpRequestDto;
import com.msk.auth.service.AuthService;
import com.msk.auth.service.RefreshTokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * This is A auth controller class.
 *
 * @author Kousik Manik
 */
@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

  @Autowired
  private AuthService authService;

  @Autowired
  private RefreshTokenService refreshTokenService;

  @Autowired
  private HttpServletRequest httpServletRequest;

  @PostMapping("/send/otp")
  public ResponseEntity<?> sendMobileOtp(@Valid @RequestBody SendMobileOtpRequestDto dto) {
    return authService.sendMobileOtp(dto);
  }

  @PostMapping("/verify/otp")
  public ResponseEntity<?> verifyMobileOtp(@Valid @RequestBody VerifyMobileOtpRequestDto dto) {
    return authService.verifyMobileOtp(dto, httpServletRequest);
  }

  @PostMapping("/user/register")
  public ResponseEntity<?> registerUser(@Valid @RequestBody RegistrationRequestDto dto) throws Exception {
    return authService.registerUser(dto, httpServletRequest);
  }

  @PostMapping("/user/register/verify/otp")
  public ResponseEntity<?> registerVerifyOtp(@Valid @RequestBody VerifyMobileOtpRequestDto dto) {
    return authService.registerVerifyOtp(dto, httpServletRequest);
  }


  @PostMapping("/user/login/email-password")
  public ResponseEntity<?> logInUserWithEmailAndPassword(@Valid @RequestBody EmailLogInRequestDto dto) {
    return authService.logInUserWithEmailAndPassword(dto, httpServletRequest);
  }

  @GetMapping("/generate/new/token")
  public ResponseEntity<?> generateNewTokenWithRefreshToken() {
    return refreshTokenService.generateNewTokenWithRefreshToken(httpServletRequest.getHeader(Literal.refreshToken));
  }

  @PostMapping("/admin/user/register")
  public ResponseEntity<?> registerAdminUser(@Valid @RequestBody AdminRegistrationRequestDto dto) throws Exception {
    return authService.registerAdminUser(dto);
  }

  @PostMapping("/admin/user/login/email-password")
  public ResponseEntity<?> logInAdminUserWithEmailAndPassword(@Valid @RequestBody AdminLogInRequestDto dto) {
    return authService.adminLogin(dto, httpServletRequest);
  }


}

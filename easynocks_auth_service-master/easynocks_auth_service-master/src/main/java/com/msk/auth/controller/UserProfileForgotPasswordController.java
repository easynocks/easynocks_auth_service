package com.msk.auth.controller;

import com.easynoks.database.constant.RegexConstant;
import com.easynoks.database.dto.request.ForgotPasswordRequestDto;
import com.easynoks.database.dto.request.VerifyMobileOtpRequestDto;
import com.msk.auth.service.UserProfileForgotPasswordService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * This is a controller class for user profile forgot password.
 *
 * @author Kousik Manik
 */
@RestController
@RequestMapping("/api/v1/user/forgot/password")
public class UserProfileForgotPasswordController {

  @Autowired
  private UserProfileForgotPasswordService userProfileForgotPasswordService;

  @Autowired
  private HttpServletRequest httpServletRequest;

  @GetMapping("/send-otp")
  public ResponseEntity<?> forgotPasswordSendOtp(@Valid @RequestParam("emailId")
                                                 @NotNull(message = "emailId cannot be null")
                                                 @Pattern(regexp = RegexConstant.EMAIL_REGEX,
                                                     message = "Invalid emailId")
                                                 String emailId) {
    return userProfileForgotPasswordService.forgotPasswordSendOtp(emailId);
  }

  @PostMapping("/verify-otp")
  public ResponseEntity<?> forgotPasswordVerifyOtp(@Valid @RequestBody VerifyMobileOtpRequestDto dto) {
    return userProfileForgotPasswordService.forgotPasswordVerifyOtp(dto, httpServletRequest);
  }

  @PostMapping("/submit")
  public ResponseEntity<?> forgotPassword(@Valid @RequestBody ForgotPasswordRequestDto dto) {
    return userProfileForgotPasswordService.forgotPassword(dto, httpServletRequest);
  }

}

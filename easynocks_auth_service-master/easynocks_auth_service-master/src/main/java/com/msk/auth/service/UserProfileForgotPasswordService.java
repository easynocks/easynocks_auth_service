package com.msk.auth.service;

import com.easynoks.database.dto.request.ForgotPasswordRequestDto;
import com.easynoks.database.dto.request.VerifyMobileOtpRequestDto;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;

/**
 * This is a User Profile Forgot Password Interface Class.
 *
 * @author Kousik Manik
 */
public interface UserProfileForgotPasswordService {

  public ResponseEntity<?> forgotPasswordSendOtp(String emailId);

  public ResponseEntity<?> forgotPasswordVerifyOtp(VerifyMobileOtpRequestDto dto, HttpServletRequest request);

  public ResponseEntity<?> forgotPassword(ForgotPasswordRequestDto dto, HttpServletRequest request);

}

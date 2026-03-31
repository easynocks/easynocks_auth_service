package com.msk.auth.service;

import com.easynoks.database.dto.request.AdminLogInRequestDto;
import com.easynoks.database.dto.request.AdminRegistrationRequestDto;
import com.easynoks.database.dto.request.EmailLogInRequestDto;
import com.easynoks.database.dto.request.RegistrationRequestDto;
import com.easynoks.database.dto.request.SendMobileOtpRequestDto;
import com.easynoks.database.dto.request.VerifyMobileOtpRequestDto;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;

/**
 * This is Auth Service Interface Class.
 *
 * @author Kousik Manik
 */
public interface AuthService {

  public ResponseEntity<?> sendMobileOtp(SendMobileOtpRequestDto dto);

  public ResponseEntity<?> verifyMobileOtp(VerifyMobileOtpRequestDto dto, HttpServletRequest request);

  public ResponseEntity<?> registerUser(RegistrationRequestDto dto, HttpServletRequest request) throws Exception;

  public ResponseEntity<?> registerVerifyOtp(VerifyMobileOtpRequestDto dto, HttpServletRequest request);

  public ResponseEntity<?> logInUserWithEmailAndPassword(EmailLogInRequestDto dto, HttpServletRequest request);

  public ResponseEntity<?> registerAdminUser(AdminRegistrationRequestDto adminRegistrationRequestDto);

  public ResponseEntity<?> adminLogin(AdminLogInRequestDto adminLogInRequestDto, HttpServletRequest request);

}

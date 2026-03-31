package com.msk.auth;

import com.easynoks.database.constant.PackageNameConstant;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Entry point for the Authentication Service application.
 * <p>
 * This class bootstraps the Spring Boot application context and launches
 * the embedded server. It serves as the main entry point of the service.
 * </p>
 *
 * @author Kousik Manik
 */
@SpringBootApplication(scanBasePackages = {
    PackageNameConstant.DATABASE_PACKAGE_NAME,
    PackageNameConstant.AUTH_SERVICE_PACKAGE_NAME
})
@EnableScheduling
public class AuthApplication {

  /**
   * Main method which starts the Spring Boot application.
   *
   * @param args command-line arguments passed during application startup
   */
  public static void main(String[] args) {
    SpringApplication.run(AuthApplication.class, args);
  }

}


package com.msk.auth.controller;

import com.msk.auth.service.HealthCheckService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * This is a controller class for health check.
 *
 * @author Kousik Manik
 */
@RestController
@RequestMapping("/api/v1/health-check")
public class HealthCheckController {

  @Autowired
  private HealthCheckService healthCheckService;

  @GetMapping("/status")
  public String checkApplicationHealth() {
    return healthCheckService.checkApplicationHealth();
  }

}

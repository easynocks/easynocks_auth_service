package com.msk.auth.serviceimpl;

import com.msk.auth.service.HealthCheckService;
import org.springframework.stereotype.Service;

/**
 * This is a service implementation class for health check service interface class.
 *
 * @author Kousik Manik
 */
@Service
public class HealthCheckServiceImpl implements HealthCheckService {


  /**
   * This Method Return Just A String Message For Check Application Is Still Active Or Not.
   *
   * @return @{@link String}
   */
  @Override
  public String checkApplicationHealth() {
    return "EASY_NOKS_AUTH_SERVICE";
  }
}

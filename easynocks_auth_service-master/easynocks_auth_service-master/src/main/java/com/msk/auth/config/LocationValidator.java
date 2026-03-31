package com.msk.auth.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * This is a Location Validator class for all API.
 *
 * @author Kousik Manik
 */
@Component
public class LocationValidator {

  @Value("${min-latitude}")
  private double minLatitude;

  @Value("${max-latitude}")
  private double maxLatitude;

  @Value("${min-longitude}")
  private double minLongitude;

  @Value("${max-longitude}")
  private double maxLongitude;

  /**
   * Method for validating the location configuration.
   *
   * @param latitude  the latitude
   * @param longitude the longitude
   * @return true if within configured bounds
   */
  public boolean isWithinConfigState(double latitude, double longitude) {
    return latitude >= minLatitude && latitude <= maxLatitude
        && longitude >= minLongitude && longitude <= maxLongitude;
  }

}
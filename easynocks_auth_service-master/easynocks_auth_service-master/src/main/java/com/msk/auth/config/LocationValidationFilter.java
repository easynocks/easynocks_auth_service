package com.msk.auth.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import lombok.NonNull;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Filter that validates user location based on latitude and longitude headers.
 * Only requests from within West Bengal are allowed.
 *
 * @author Kousik Manik
 */
public class LocationValidationFilter extends OncePerRequestFilter {

  private final String stateName;
  private final LocationValidator locationValidator;

  public LocationValidationFilter(
      String stateName,
      LocationValidator locationValidator) {
    this.stateName = stateName;
    this.locationValidator = locationValidator;
  }

  /**
   * This is a preHandle Method for all Api Which Are Check Is This Valid Location Request.
   *
   * @param request @{@link HttpServletRequest}
   * @param response @{@link HttpServletResponse}
   */
  @Override
  protected void doFilterInternal(HttpServletRequest request,
                                  @NonNull HttpServletResponse response,
                                  @NonNull FilterChain filterChain)
      throws ServletException, IOException {

    String path = request.getRequestURI();
    if (path.startsWith("/mks-auth/api/v1/health-check") || path.equals("/mks-auth/.well-known/jwks.json")) {
      filterChain.doFilter(request, response);
      return;
    }

    String latHeader = request.getHeader("X-Latitude");
    String lonHeader = request.getHeader("X-Longitude");

    if (latHeader == null || lonHeader == null) {
      response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
      response.getWriter().write("Location headers missing (X-Latitude, X-Longitude)");
      return;
    }

    try {
      double lat = Double.parseDouble(latHeader);
      double lon = Double.parseDouble(lonHeader);

      if (!locationValidator.isWithinConfigState(lat, lon)) {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.getWriter().write("Access denied: Only users from " + stateName + " are allowed.");
        return;
      }

    } catch (NumberFormatException e) {
      response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
      response.getWriter().write("Invalid latitude/longitude format.");
      return;
    }

    filterChain.doFilter(request, response);
  }
}

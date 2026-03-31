package com.msk.auth.config;

import com.msk.auth.config.jwt.JwtTokenFilter;
import java.util.Arrays;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.XXssProtectionHeaderWriter;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * SecurityConfig is a configuration class that customizes the Spring Security
 * settings for the application. It defines the security rules, filters, and
 * configurations for authentication, authorization, and response headers.
 *
 * @author kousik manik
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

  @Value("${state-name}")
  private String stateName;

  @Autowired
  private JwtTokenFilter jwtTokenFilter;

  @Autowired
  private CustomAuthenticationEntryPoint customAuthenticationEntryPoint;

  @Autowired
  private LocationValidator locationValidator;

  @Bean
  protected SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

    headerConfig(http)
        .addFilterBefore(new LocationValidationFilter(stateName, locationValidator),
            UsernamePasswordAuthenticationFilter.class)
        .addFilterBefore(new HostValidationFilter(new ApprovedHostsRequestMatcher()),
            UsernamePasswordAuthenticationFilter.class)
        .addFilterBefore(jwtTokenFilter, UsernamePasswordAuthenticationFilter.class)
        .exceptionHandling(config ->
            config.authenticationEntryPoint(customAuthenticationEntryPoint))
        .sessionManagement(config ->
            config.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .cors(cors -> cors.configurationSource(corsConfigurationSource()))
        .csrf(AbstractHttpConfigurer::disable);

    configureRequestMatchers(http);
    return http.build();
  }

  private void configureRequestMatchers(HttpSecurity http) throws Exception {
    http
        .authorizeHttpRequests(authorizationManagerRequestMatcherRegistry ->
            authorizationManagerRequestMatcherRegistry
                .requestMatchers("/.well-known/jwks.json").permitAll()
                .requestMatchers("/api/v1/health-check/**").permitAll()
                .requestMatchers("/api/v1/auth/**").permitAll()
                .requestMatchers("/api/v1/skill/**").permitAll()
                .anyRequest().fullyAuthenticated());
  }


  private HttpSecurity headerConfig(HttpSecurity http) throws Exception {
    return http
        .headers(headers -> headers
            .cacheControl(HeadersConfigurer.CacheControlConfig::disable)
            .httpStrictTransportSecurity(https -> https
                .includeSubDomains(true)
                .maxAgeInSeconds(31536000))
            .frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin)
            .contentSecurityPolicy(csp -> csp
                .policyDirectives("default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com;")
                .policyDirectives("style-src 'self' 'unsafe-inline'")
                .policyDirectives("img-src 'self' https:")
                .policyDirectives("font-src 'self'")
                .policyDirectives("connect-src 'self' https:")
                .policyDirectives("form-action 'self'")
                .policyDirectives("media-src 'self'")
                .policyDirectives("object-src 'none'")
                .policyDirectives("worker-src 'self'")
                .policyDirectives("child-src 'none'")
                .policyDirectives("plugin-types 'application/pdf'")
                .policyDirectives("upgrade-insecure-requests"))
            .xssProtection(xss -> xss
                .headerValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED))
            .referrerPolicy(referrer -> referrer
                .policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.SAME_ORIGIN))
            .permissionsPolicyHeader(permissions -> permissions
                .policy("geolocation=(self), microphone=()")));
  }

  /**
   * Configures CORS (Cross-Origin Resource Sharing) for the application.
   * Defines the allowed origins, headers, methods, and credentials for CORS requests.
   *
   * @return The configured CorsConfigurationSource.
   */
  @Bean
  public CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration configuration = new CorsConfiguration();
    // Set allowed origin patterns to permit requests from specified origins
    configuration.setAllowedOriginPatterns(List.of("*"));
    configuration.setAllowedHeaders(List.of("*"));
    configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE", "HEAD"));
    // Allow credentials in CORS requests
    configuration.setAllowCredentials(true);
    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/**", configuration);
    return source;
  }

  /**
   * this is a password encoder bean method .
   *
   * @return @{@link PasswordEncoder}
   */
  @Bean
  public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
  }

  /**
   * This is a rest template bean method.
   *
   * @return @{@link RestTemplate}
   */
  @Bean
  public RestTemplate restTemplate() {
    return new RestTemplate();
  }

}

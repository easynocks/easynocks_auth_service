package com.msk.auth.config;

import com.msk.auth.utility.StringUtils;
import jakarta.servlet.http.HttpServletRequest;
import java.util.regex.Pattern;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * A custom {@link RequestMatcher} implementation that validates whether the "Host" header
 * in an incoming HTTP request matches an approved list of hosts.
 * This class uses a pre-defined regular expression pattern to identify allowed hosts.
 * If the "Host" header is empty or not present, or if it fails to match one of the approved
 * patterns, the request will not be approved.
 * The validation logic ensures that only requests from known, trusted hosts are processed,
 * enhancing security by preventing unauthorized access.
 * Logs appropriate error messages in case of invalid or disallowed hosts.
 *
 * @author kousik manik
 */
@Slf4j
public class ApprovedHostsRequestMatcher implements RequestMatcher {
  private final Pattern allowedHostPattern = Pattern.compile(
      "^(localhost:9032"
          + "|98\\.70\\.121\\.33(:9032)?"
          + "|172\\.31\\.32\\.14(:9032)?"
          + "|ec2-65-0-133-80\\.ap-south-1\\.compute\\.amazonaws\\.com(:9030)?"
          + "|snehbharat\\.com"
          + "|www\\.snehbharat\\.com)$",
      Pattern.CASE_INSENSITIVE
  );

  @Override
  public boolean matches(HttpServletRequest request) {
    String host = request.getHeader("Host").trim();
    if (!StringUtils.isNotNullAndNotEmpty(host)) {
      log.error("Host header is empty or null");
      return false;
    }
    boolean isHostAllowed = allowedHostPattern.matcher(host).matches();
    if (!isHostAllowed) {
      log.error("host=[{}] is not allowed", host);
    }
    return isHostAllowed;
  }
}
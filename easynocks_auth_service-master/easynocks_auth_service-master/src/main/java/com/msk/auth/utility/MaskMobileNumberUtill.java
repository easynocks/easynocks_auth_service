package com.msk.auth.utility;

/**
 * This is a Mask Mobile Number utility class.
 *
 * @author Kousik Manik
 */
public class MaskMobileNumberUtill {

  /**
   * Masks a mobile number so that only the last 4 digits are visible.
   * Non-digit characters are removed before masking.
   * <p>Examples:</p>
   * <ul>
   *   <li>{@code "9876543210" -> "******3210"}</li>
   *   <li>{@code "+91-98765-43210" -> "******3210"}</li>
   *   <li>{@code "1234" -> "1234"}</li>
   * </ul>
   *
   * @param mobile the original mobile number
   * @return a masked representation with only the last 4 digits visible
   */
  public static String maskMobileNumber(String mobile) {
    if (mobile == null) {
      return "";
    }
    // Keep only digits
    String digits = mobile.replaceAll("\\D", "");
    if (digits.length() <= 4) {
      return digits;
    }
    int visible = 4;
    int maskedLen = digits.length() - visible;
    return "*".repeat(maskedLen) + digits.substring(maskedLen);
  }

}

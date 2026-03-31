package com.msk.auth.exceptions;

/**
 * Customize exception class for SnehBharat.
 *
 * @author Kousik manik
 */
public class MskException extends Exception {
  private String message;

  public MskException() {
    super();
  }

  public MskException(String message) {
    super(message);
  }

  @Override
  public String getMessage() {
    return super.getMessage();
  }

  public void setMessage(String message) {
    this.message = message;
  }
}


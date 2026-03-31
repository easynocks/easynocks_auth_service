package com.msk.auth.service;

import org.springframework.http.ResponseEntity;

/**
 * This Is a Skill Service Interface class.
 *
 * @author Kousik Manik
 */
public interface SkillService {

  public ResponseEntity<?> getAllActiveSkill();

}

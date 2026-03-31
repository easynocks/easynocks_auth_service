package com.msk.auth.controller;

import com.msk.auth.service.SkillService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * This is A Skill Controller class.
 */
@RestController
@RequestMapping("/api/v1/skill")
public class SkillController {

  @Autowired
  private SkillService skillService;

  @GetMapping("/get/all")
  public ResponseEntity<?> getAllActiveSkill() {
    return skillService.getAllActiveSkill();
  }

}

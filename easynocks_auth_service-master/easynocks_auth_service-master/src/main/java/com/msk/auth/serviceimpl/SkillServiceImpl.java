package com.msk.auth.serviceimpl;

import com.easynoks.database.model.common.Skill;
import com.easynoks.database.repository.SkillRepository;
import com.msk.auth.response.BaseResponse;
import com.msk.auth.service.SkillService;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;

/**
 * This Is a Skill Service Implementation class.
 */
@Service
public class SkillServiceImpl implements SkillService {

  @Autowired
  private SkillRepository skillRepository;

  @Autowired
  private BaseResponse baseResponse;

  private static final Logger logger = LoggerFactory.getLogger(SkillServiceImpl.class);


  /**
   * Retrieves all active skills from the database.
   *
   * <p>This method fetches all skills where {@code isActive = true} and returns them
   * in a success response. If an unexpected error occurs during processing, an internal
   * server error response is returned.</p>
   *
   * <p><b>Responses:</b></p>
   * <ul>
   *     <li><b>200 OK</b> - Successfully retrieved list of active skills</li>
   *     <li><b>500 INTERNAL_SERVER_ERROR</b> - Unexpected server exception occurred</li>
   * </ul>
   *
   * @return ResponseEntity containing the list of active skills or an error message
   */
  @Override
  public ResponseEntity<?> getAllActiveSkill() {

    logger.info("Fetching all active skills...");

    try {
      List<Skill> skills = skillRepository.findByIsActiveTrue();

      logger.info("Successfully fetched {} active skills", skills.size());

      return baseResponse.successResponse(
          "Active skills fetched successfully.",
          skills
      );
    } catch (Exception e) {

      logger.error("Failed to fetch active skills due to unexpected error: {}", e.getMessage(), e);

      return baseResponse.errorResponse(
          HttpStatus.INTERNAL_SERVER_ERROR,
          "Unable to fetch skills at the moment. Please try again later."
      );
    }
  }
}

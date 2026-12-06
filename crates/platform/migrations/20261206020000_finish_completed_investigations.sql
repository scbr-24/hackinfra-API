-- Findings whose investigation already completed without a patch must not stay
-- in the investigating spinner. Move them to review.
UPDATE findings f
SET status = 'pending_approval',
    stage = 'validating',
    validation = COALESCE(validation, 'Investigacion completada sin parche; revisar evidencia')
WHERE f.status = 'investigating'
  AND EXISTS (
      SELECT 1 FROM jobs j
      WHERE j.finding_id = f.id AND j.kind = 'investigation' AND j.state = 'COMPLETED'
  );

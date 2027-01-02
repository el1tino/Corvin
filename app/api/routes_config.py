from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from ..auth.deps import api_permission
from ..database import get_db
from ..models import CustomerConfig, User
from ..schemas.config import CustomerConfigIn
from ..services import applicability_service, approval_service
from ..services.config_service import ConfigValidationError, settings_checks, update_customer_config
from ..services.permissions import Action
from .deps import get_customer_config
from .serializers import serialize_approval

router = APIRouter(prefix="/api/config", tags=["config"])


@router.get("")
def get_config(
    config: CustomerConfig = Depends(get_customer_config),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW)),
) -> dict:
    return {
        "entity_name": config.entity_name,
        "member_state": config.member_state,
        "default_timezone": config.default_timezone,
        "dora_authority_name": config.dora_authority_name,
        "dora_authority_contact": config.dora_authority_contact,
        "dora_lei": config.dora_lei,
        "dora_form_entity_type": config.dora_form_entity_type,
        "dora_contact_name": config.dora_contact_name,
        "dora_contact_email": config.dora_contact_email,
        "dora_contact_phone": config.dora_contact_phone,
        "dora_second_contact_name": config.dora_second_contact_name,
        "dora_second_contact_email": config.dora_second_contact_email,
        "dora_second_contact_phone": config.dora_second_contact_phone,
        "dora_parent_name": config.dora_parent_name,
        "dora_parent_lei": config.dora_parent_lei,
        "nis2_csirt_or_authority_name": config.nis2_csirt_or_authority_name,
        "nis2_csirt_or_authority_contact": config.nis2_csirt_or_authority_contact,
        "gdpr_supervisory_authority_name": config.gdpr_supervisory_authority_name,
        "gdpr_supervisory_authority_contact": config.gdpr_supervisory_authority_contact,
        "gdpr_dpo_contact": config.gdpr_dpo_contact,
        "entity_type": config.entity_type,
        "regimes": list(config.regimes or []),
        "nis2_override_reason": config.nis2_override_reason,
        "nis2_identified_entity": config.nis2_identified_entity,
        "nis2_trust_services": config.nis2_trust_services,
        "repeats_exempt": config.repeats_exempt,
        "uk_payment_services": config.uk_payment_services,
        "uk_financial_stability": config.uk_financial_stability,
        "uk_frn": config.uk_frn,
        "uk_parent_frn": config.uk_parent_frn,
        "uk_contact_role": config.uk_contact_role,
        "uk_contact_department": config.uk_contact_department,
        "uk_second_contact_role": config.uk_second_contact_role,
        "uk_second_contact_department": config.uk_second_contact_department,
        "uk_regulator_contact": config.uk_regulator_contact,
        "sg_fi_code": config.sg_fi_code,
        "sg_review_officer": config.sg_review_officer,
        "dora_reference_optional": config.dora_reference_optional,
        "nis2_reference_optional": config.nis2_reference_optional,
        "gdpr_reference_optional": config.gdpr_reference_optional,
        "uk_incident_reference_optional": config.uk_incident_reference_optional,
        "mas_incident_reference_optional": config.mas_incident_reference_optional,
        "pdpa_reference_optional": config.pdpa_reference_optional,
        "retention_days": dict(config.retention_days or {}),
        "applicability": applicability_service.for_config(config).to_dict(),
        # Changes that stop a regime applying, waiting for a second person or
        # applied alone and waiting for review (brief item C6).
        "held_changes": [serialize_approval(check) for check in settings_checks(db)],
    }


@router.put("")
@router.patch("")
def update_config(
    payload: CustomerConfigIn,
    response: Response,
    config: CustomerConfig = Depends(get_customer_config),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CHANGE_SETTINGS)),
) -> dict:
    """A change that stops a regime applying, once applicability is set up,
    needs a `reason` and is held for a second person: 202, with the check in
    `held_changes`. The other fields apply at once."""
    # Only the fields the client sent are changed. Filling the rest from the
    # schema defaults would let {"entity_name": ...} silently blank every
    # authority contact and reset the timezone.
    try:
        update = update_customer_config(
            db,
            config,
            payload.model_dump(exclude_unset=True, exclude={"reason"}),
            user,
            reason=payload.reason,
        )
    except ConfigValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except approval_service.ApprovalReasonError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if update.held is not None:
        response.status_code = 202
    return get_config(config, db=db)

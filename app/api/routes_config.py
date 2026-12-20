from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from ..auth.deps import api_permission
from ..config import get_settings
from ..database import get_db
from ..drafting.llm_client import residency_status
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
        "nis2_csirt_or_authority_name": config.nis2_csirt_or_authority_name,
        "nis2_csirt_or_authority_contact": config.nis2_csirt_or_authority_contact,
        "gdpr_supervisory_authority_name": config.gdpr_supervisory_authority_name,
        "gdpr_supervisory_authority_contact": config.gdpr_supervisory_authority_contact,
        "hosting_region": config.hosting_region,
        "allow_non_eu_llm": config.allow_non_eu_llm,
        "llm_residency": _llm_residency(config),
        "entity_type": config.entity_type,
        "regimes": list(config.regimes or []),
        "nis2_override_reason": config.nis2_override_reason,
        "nis2_identified_entity": config.nis2_identified_entity,
        "dora_reference_optional": config.dora_reference_optional,
        "nis2_reference_optional": config.nis2_reference_optional,
        "gdpr_reference_optional": config.gdpr_reference_optional,
        "retention_days": dict(config.retention_days or {}),
        "applicability": applicability_service.for_config(config).to_dict(),
        # Changes that stop a regime applying, waiting for a second person or
        # applied alone and waiting for review (brief item C6).
        "held_changes": [serialize_approval(check) for check in settings_checks(db)],
    }


def _llm_residency(config: CustomerConfig) -> dict:
    """What the drafting guard will actually do, so an API client never has to
    guess whether allow_non_eu_llm on its own is enough (it is not)."""
    settings = get_settings()
    status = residency_status(settings, admin_allows_non_eu=config.allow_non_eu_llm)
    return {
        "provider": status.endpoint.provider,
        "endpoint": status.endpoint.host,
        "region": status.endpoint.region,
        "eu_guaranteed": status.provider_is_eu,
        # As declared in LLM_PROVIDER_REGION; shown, never trusted.
        "provider_region": settings.llm_provider_region,
        "environment_allows_non_eu": status.environment_allows_non_eu,
        "admin_allows_non_eu": status.admin_allows_non_eu,
        "allowed": status.allowed,
        "reason": status.reason,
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
    # authority contact, reset the timezone and withdraw the admin's
    # non-EU confirmation.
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

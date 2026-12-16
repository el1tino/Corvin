from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..auth.deps import require_admin
from ..database import get_db
from ..models import CustomerConfig, User
from ..schemas.config import CustomerConfigIn
from ..services.config_service import update_customer_config
from .deps import get_customer_config

router = APIRouter(prefix="/api/config", tags=["config"])


@router.get("")
def get_config(config: CustomerConfig = Depends(get_customer_config)) -> dict:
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
    }


@router.put("")
def update_config(
    payload: CustomerConfigIn,
    config: CustomerConfig = Depends(get_customer_config),
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
) -> dict:
    update_customer_config(db, config, payload.model_dump(), user)
    return get_config(config)

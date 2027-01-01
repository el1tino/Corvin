"""The official forms Corvin fills in, and which text is on which."""

from __future__ import annotations

from .dora_form_service import FORM as DORA_FORM
from .mas_form_service import FORM as MAS_FORM
from .official_form import OfficialForm
from .uk_form_service import FORM as UK_FORM

FORMS: tuple[OfficialForm, ...] = (DORA_FORM, UK_FORM, MAS_FORM)
BY_PAGE = {form.page: form for form in FORMS}
BY_STAGE = {stage: form for form in FORMS for stage in form.stages}

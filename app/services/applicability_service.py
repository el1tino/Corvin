"""Which incident-reporting regimes apply to this entity.

Set once by an admin (entity type and regimes in Settings) and applied to
every classification run:

- DORA applies to financial entities (DORA Article 2(1)) and to nothing else.
- NIS2 incident reporting does not apply to a DORA financial entity: DORA is
  the sector-specific act that displaces it (NIS2 Article 4(1), recital 28).
  An admin can still have NIS2 evaluated, for example where a national rule
  asks for it, by recording a reason. That reason is audited with the
  admin's name like every other settings change.
- GDPR stands on its own: whether it applies does not depend on DORA or NIS2.
- With no entity type or no regimes set, all three are evaluated, as before
  this setting existed, and every run carries a warning saying so.
- A firm of a country outside the EU is under that country's laws instead: its
  type says which (app/laws.py).

This module only reads settings; it never changes state.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .. import laws
from ..laws import law_name
from ..models import CustomerConfig
from ..schemas.config import ENTITY_TYPES, REGIMES

NOT_CONFIGURED_WARNING = (
    "Applicability is not set, so all three regimes (DORA, NIS2 and GDPR) were evaluated. "
    "An admin should set the entity type and regimes in Settings."
)
DORA_INSTEAD = (
    "Not applicable, DORA applies instead. NIS2 Article 4(1) and recital 28: DORA is the "
    "sector-specific act for ICT incident reporting by financial entities."
)


@dataclass(frozen=True)
class FrameworkApplicability:
    applies: bool
    label: str
    reason: str


@dataclass(frozen=True)
class Applicability:
    configured: bool
    warning: str | None
    entity_type: str
    regimes: tuple[str, ...]
    nis2_override_reason: str
    # The laws of the entity's own country, each with whether it applies.
    frameworks: dict[str, FrameworkApplicability]

    def covers(self, framework: str) -> bool:
        """False for another country's law, which is never mentioned. A rule
        file someone added is everybody's."""
        return framework in self.frameworks or framework not in REGIMES

    def applies(self, framework: str) -> bool:
        found = self.frameworks.get(framework)
        return self.covers(framework) and (found is None or found.applies)

    def to_dict(self) -> dict:
        return {
            "configured": self.configured,
            "warning": self.warning,
            "entity_type": self.entity_type,
            "regimes": list(self.regimes),
            "nis2_override_reason": self.nis2_override_reason,
            "frameworks": {
                fw: {"applies": a.applies, "label": a.label, "reason": a.reason}
                for fw, a in self.frameworks.items()
            },
        }


def is_dora_financial_entity(entity_type: str | None) -> bool:
    return ENTITY_TYPES.get(entity_type or "", ("", False))[1]


def entity_type_label(entity_type: str | None) -> str:
    if firm := laws.firm(entity_type):
        return firm.label
    return ENTITY_TYPES[entity_type][0] if entity_type in ENTITY_TYPES else ""


def validate(entity_type: str | None, regimes: Iterable[str]) -> str | None:
    """The one rule that ties the two settings together, or None if they agree.

    Only checked once both are set: an admin may save them one at a time,
    and until both are there nothing is narrowed anyway.
    """
    regimes = set(regimes)
    if laws.country_of(entity_type):
        return None  # they follow from the type
    for country in laws.ALL_COUNTRIES:
        own = {law for firm in country.firms.values() for law in firm.laws} - set(laws.EU_LAWS)
        if wrong := sorted(own & regimes):
            return (
                f"{law_name(wrong[0])} applies only to {country.adjective} firms; "
                "choose the laws that apply instead"
            )
    if not entity_type or not regimes:
        return None
    financial = is_dora_financial_entity(entity_type)
    label = entity_type_label(entity_type)
    if financial and "dora" not in regimes:
        return f"DORA applies to a {label.lower()} (DORA Article 2(1)); keep DORA selected"
    if not financial and "dora" in regimes:
        return (
            "DORA incident reporting applies only to financial entities; "
            "choose a financial entity type or untick DORA"
        )
    return None


def _not_selected(framework: str) -> FrameworkApplicability:
    return FrameworkApplicability(
        False,
        "Not applicable (not selected in Settings)",
        f"{law_name(framework)} is not selected in Settings.",
    )


def _uk_frameworks(entity_type: str) -> dict[str, FrameworkApplicability]:
    firm = laws.UK_FIRMS[entity_type]
    return {
        laws.UK_INCIDENT: FrameworkApplicability(
            True,
            "",
            f"{firm.label}: {firm.report} reports to {laws.regulators(entity_type)} "
            f"(FCA SUP 15.18{', PRA Regulatory Reporting 25' if firm.pra else ''}).",
        )
        if firm.report
        else FrameworkApplicability(
            False,
            "Not applicable (not authorised by the FCA or the PRA)",
            "The rules cover firms the FCA or the PRA authorises (FCA SUP 15.18.1R).",
        ),
        "gdpr": FrameworkApplicability(True, "", "The UK GDPR applies to every UK organisation."),
    }


def _sg_frameworks(entity_type: str) -> dict[str, FrameworkApplicability]:
    firm = laws.SG_FIRMS[entity_type]
    return {
        laws.MAS_INCIDENT: FrameworkApplicability(
            True,
            "",
            f"{firm.label}: it reports serious IT incidents to MAS, the Monetary Authority of Singapore "
            f"(Notice {firm.notice}).",
        )
        if firm.notice
        else FrameworkApplicability(
            False,
            "Not applicable (not regulated by MAS)",
            "MAS's notices cover the firms it regulates.",
        ),
        laws.PDPA: FrameworkApplicability(
            True,
            "",
            "The Personal Data Protection Act applies to every organisation in Singapore that is not a "
            "public agency (PDPA section 4).",
        ),
    }


# Each country's own laws, with whether they apply to a firm type and why.
_FRAMEWORKS: dict[str, Callable[[str], dict[str, FrameworkApplicability]]] = {
    laws.UNITED_KINGDOM.code: _uk_frameworks,
    laws.SINGAPORE.code: _sg_frameworks,
}


def assess(
    entity_type: str | None, regimes: Iterable[str], nis2_override_reason: str | None
) -> Applicability:
    entity_type = entity_type or ""
    if country := laws.country_of(entity_type):
        return Applicability(
            configured=True,
            warning=None,
            entity_type=entity_type,
            regimes=tuple(laws.laws_of(entity_type) or ()),
            nis2_override_reason="",
            frameworks=_FRAMEWORKS[country.code](entity_type),
        )
    regimes = tuple(r for r in laws.EU_LAWS if r in set(regimes or ()))
    override = (nis2_override_reason or "").strip()

    if not entity_type or not regimes:
        evaluated = FrameworkApplicability(
            True, "", "Applicability is not set; evaluated in case it applies."
        )
        return Applicability(
            configured=False,
            warning=NOT_CONFIGURED_WARNING,
            entity_type=entity_type,
            regimes=regimes,
            nis2_override_reason=override,
            frameworks=dict.fromkeys(laws.EU_LAWS, evaluated),
        )

    label = entity_type_label(entity_type)
    frameworks: dict[str, FrameworkApplicability] = {}
    frameworks["dora"] = (
        FrameworkApplicability(True, "", f"Selected in Settings: {label}.")
        if "dora" in regimes
        else _not_selected("dora")
    )
    if is_dora_financial_entity(entity_type):
        frameworks["nis2"] = (
            FrameworkApplicability(True, "", f"Evaluated by admin override although DORA applies: {override}")
            if override
            else FrameworkApplicability(False, "Not applicable, DORA applies instead", DORA_INSTEAD)
        )
    else:
        frameworks["nis2"] = (
            FrameworkApplicability(True, "", f"Selected in Settings: {label}.")
            if "nis2" in regimes
            else _not_selected("nis2")
        )
    frameworks["gdpr"] = (
        FrameworkApplicability(True, "", "Selected in Settings.")
        if "gdpr" in regimes
        else _not_selected("gdpr")
    )
    return Applicability(
        configured=True,
        warning=None,
        entity_type=entity_type,
        regimes=regimes,
        nis2_override_reason=override,
        frameworks=frameworks,
    )


def for_config(config: CustomerConfig | None) -> Applicability:
    if config is None:
        return assess(None, (), None)
    return assess(config.entity_type, config.regimes or (), config.nis2_override_reason)

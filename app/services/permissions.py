"""Who may do what: the one permission policy (brief item C5).

Every action a person can take is named here with the roles allowed to take
it. The services check it before changing anything, so no route, script or
job can do an action its user's role does not allow. Every route also
declares its action (app/auth/deps.py), so the JSON API and the dashboard
answer the same question the same way; tests/test_permissions.py walks
every route for every role and fails if a route declares nothing.

Roles nest: an admin can do everything compliance can, and compliance
everything an analyst can.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

from ..models import Role, User

ANYONE = frozenset({Role.ANALYST, Role.COMPLIANCE, Role.ADMIN})
COMPLIANCE = frozenset({Role.COMPLIANCE, Role.ADMIN})
ADMIN = frozenset({Role.ADMIN})


class Action(enum.StrEnum):
    VIEW = "view"
    CREATE_INCIDENT = "create_incident"
    EDIT_FACTS = "edit_facts"
    CLASSIFY = "classify"
    CONFIRM_CLASSIFICATION = "confirm_classification"
    DECIDE_CHECK = "decide_check"
    CLOSE_INCIDENT = "close_incident"
    ACKNOWLEDGE_REMINDERS = "acknowledge_reminders"
    CLOSE_WITH_EXCEPTION = "close_with_exception"
    REOPEN_INCIDENT = "reopen_incident"
    CORRECT_PROFILE = "correct_profile"
    GENERATE_DRAFT = "generate_draft"
    EDIT_DRAFT = "edit_draft"
    START_CORRECTION = "start_correction"
    EXEMPT_NOTICE = "exempt_notice"
    APPROVE_DRAFT = "approve_draft"
    RECORD_SUBMISSION = "record_submission"
    EXPORT_DRAFT = "export_draft"
    VIEW_AUDIT_TRAIL = "view_audit_trail"
    VERIFY_AUDIT_TRAIL = "verify_audit_trail"
    EXPORT_AUDIT_TRAIL = "export_audit_trail"
    ISSUE_CHECKPOINT = "issue_checkpoint"
    ERASE_PERSONAL_DATA = "erase_personal_data"
    MANAGE_USERS = "manage_users"
    CHANGE_SETTINGS = "change_settings"
    CHECK_RULES = "check_rules"
    EXPORT_BREACHES = "export_breaches"
    OWN_ACCOUNT = "own_account"


@dataclass(frozen=True)
class Rule:
    roles: frozenset[Role]
    # Completes "Only ... can ___" in the message a refused user sees.
    does: str


POLICY: dict[Action, Rule] = {
    Action.VIEW: Rule(ANYONE, "view incidents"),
    Action.CREATE_INCIDENT: Rule(ANYONE, "create incidents"),
    Action.EDIT_FACTS: Rule(ANYONE, "edit incident facts and timestamps"),
    Action.CLASSIFY: Rule(ANYONE, "run the classification engine"),
    Action.CONFIRM_CLASSIFICATION: Rule(ANYONE, "confirm a classification"),
    # Checking someone else's decision, or settling it alone (brief item
    # C6). The route declares this; the service then asks for the
    # permission the decision itself needs, and refuses the person who
    # made it and the incident's creator.
    Action.DECIDE_CHECK: Rule(ANYONE, "check a decision"),
    Action.CLOSE_INCIDENT: Rule(ANYONE, "close incidents"),
    # The owner's choice for brief item H3: anyone signed in acknowledges a
    # reminder on the incident page, which stops its escalation.
    Action.ACKNOWLEDGE_REMINDERS: Rule(ANYONE, "acknowledge reminders"),
    # Closing while statutory deadlines are open (brief item C4). The route
    # declares CLOSE_INCIDENT; the service asks for this one as well.
    Action.CLOSE_WITH_EXCEPTION: Rule(COMPLIANCE, "close an incident with open deadlines"),
    # A closed incident takes no changes until it is reopened. The owner's
    # choice: a compliance user or an admin, with no second person.
    Action.REOPEN_INCIDENT: Rule(COMPLIANCE, "reopen a closed incident"),
    # Changing the profile frozen on a confirmed incident (brief item C2).
    Action.CORRECT_PROFILE: Rule(COMPLIANCE, "correct an incident's regulatory profile"),
    Action.GENERATE_DRAFT: Rule(COMPLIANCE, "generate notification drafts"),
    Action.EDIT_DRAFT: Rule(COMPLIANCE, "edit notification drafts"),
    Action.START_CORRECTION: Rule(COMPLIANCE, "start a correction of a submitted notification"),
    # GDPR Article 34(3). The people who may send the notice are the ones who
    # may say it isn't needed; a second one of them has to agree.
    Action.EXEMPT_NOTICE: Rule(COMPLIANCE, "decide that people need not be told of a breach one by one"),
    # The owner's choice for brief item H1: one person allowed to record
    # submissions approves the final text; the second-person check comes
    # after the submission is recorded (C6).
    Action.APPROVE_DRAFT: Rule(COMPLIANCE, "approve the final text of a notification"),
    Action.RECORD_SUBMISSION: Rule(COMPLIANCE, "record a notification as submitted or its answer"),
    Action.EXPORT_DRAFT: Rule(COMPLIANCE, "export notification drafts"),
    Action.VIEW_AUDIT_TRAIL: Rule(COMPLIANCE, "open the audit trail"),
    Action.VERIFY_AUDIT_TRAIL: Rule(COMPLIANCE, "verify the audit trail"),
    Action.EXPORT_AUDIT_TRAIL: Rule(COMPLIANCE, "export the audit trail"),
    Action.ISSUE_CHECKPOINT: Rule(COMPLIANCE, "issue a signed checkpoint"),
    # Brief item H5, owner answer 16: compliance asks, a different person
    # with the same right checks it, and there is no emergency path.
    Action.ERASE_PERSONAL_DATA: Rule(
        COMPLIANCE, "erase an incident or personal data past its retention period"
    ),
    Action.MANAGE_USERS: Rule(ADMIN, "manage users"),
    Action.CHANGE_SETTINGS: Rule(ADMIN, "change settings"),
    # Saying Corvin's rules match the law, and warning about them when they
    # may not (the Rules page).
    Action.CHECK_RULES: Rule(COMPLIANCE, "check the rules or post a warning about them"),
    # The breach register is on screen for everyone, like the incidents in
    # it; a copy to take away is for the same people as every other export.
    Action.EXPORT_BREACHES: Rule(COMPLIANCE, "export the breach register"),
    Action.OWN_ACCOUNT: Rule(ANYONE, "manage their own account"),
}


class PermissionDenied(Exception):
    """The user's role does not allow the action. The JSON API answers 403;
    the dashboard goes back to the dashboard with the message."""

    def __init__(self, action: Action, role: Role):
        self.action, self.role = action, role
        super().__init__(denial_message(action))


def _who(roles: frozenset[Role]) -> str:
    if roles == ADMIN:
        return "an admin"
    if roles == COMPLIANCE:
        return "compliance and admin users"
    return "signed-in users"


def denial_message(action: Action) -> str:
    rule = POLICY[action]
    return f"Only {_who(rule.roles)} can {rule.does}"


def allowed(user: User | Role, action: Action) -> bool:
    role = user if isinstance(user, Role) else user.role
    return role in POLICY[action].roles


def require(user: User, action: Action) -> None:
    if not allowed(user, action):
        raise PermissionDenied(action, user.role)
